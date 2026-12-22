"""Connections and SQL building shared by the agent-facing server and the approval page."""

import getpass
import json
import os
import re
import secrets
from contextlib import contextmanager
from urllib.parse import quote

import psycopg
from psycopg import sql
from psycopg.conninfo import conninfo_to_dict, make_conninfo
from psycopg.rows import dict_row

from .policy import Policy, PolicyError, Table

READER = "mcp_reader"
APPROVER = "mcp_approver"

COMPARE = {"eq": "=", "ne": "<>", "lt": "<", "lte": "<=", "gt": ">", "gte": ">="}


def ask_admin() -> str:
    return clean_url(
        os.environ.get("SAFE_MCP_ADMIN_URL") or getpass.getpass("Admin connection string (hidden, not saved): ")
    )


def clean_url(text: str) -> str:
    """Accept a pasted connection string whose password has symbols in it. Errors never repeat any of the input."""
    text = text.strip().strip("'\"“”‘’").strip()
    match = re.fullmatch(r"(postgres(?:ql)?://)([^:/@]+):(.*)@([^@]+)", text, re.S)  # the last @ ends the password
    if not match:
        raise SystemExit("That is not a full connection string. It should look like postgresql://USER:PASSWORD@HOST:5432/postgres")
    scheme, user, password, rest = match.groups()
    if re.fullmatch(r"\[.*\]", password, re.S):
        raise SystemExit("The password is still in square brackets. Replace the brackets too, so only the password is left.")
    if re.search(r"[^A-Za-z0-9._~%!$&'()*+,;=:-]|%(?![0-9A-Fa-f]{2})", password):
        password = quote(password, safe="")  # not already encoded, so symbols such as @ # / need it
    url = f"{scheme}{user}:{password}@{rest}"
    try:
        conninfo_to_dict(url)
    except psycopg.Error:
        raise SystemExit("That connection string could not be read. Copy it again from Supabase.") from None
    return url


def with_login(conninfo: str, role: str, password: str) -> str:
    """Same database, different role. Keeps Supabase's '.project-ref' suffix on pooler usernames."""
    params = conninfo_to_dict(conninfo)
    _, dot, project = (params.get("user") or "").partition(".")
    params.update(user=role + dot + project, password=password)
    return make_conninfo(**params)


def connect(conninfo: str) -> psycopg.Connection:
    # prepare_threshold=None keeps this working behind transaction-mode poolers such as Supabase's.
    return psycopg.connect(conninfo, row_factory=dict_row, prepare_threshold=None, connect_timeout=10)


@contextmanager
def transaction(conninfo: str, policy: Policy, mode: str = ""):
    with connect(conninfo) as conn:
        if mode:
            conn.execute(sql.SQL("set transaction {}").format(sql.SQL(mode)))
        conn.execute(sql.SQL("set local statement_timeout = {}").format(sql.Literal(policy.statement_timeout_ms)))
        yield conn


def accepts_any_password(conninfo: str, role: str) -> bool:
    """True when the server uses 'trust' auth, which would make the approver passphrase meaningless."""
    try:
        connect(with_login(conninfo, role, secrets.token_hex(16))).close()
        return True
    except psycopg.OperationalError:
        return False


def relation(table: Table) -> sql.Identifier:
    return sql.Identifier(table.schema, table.relation)


def column_types(conn, table: Table) -> dict[str, str]:
    rows = conn.execute(
        """select a.attname as name, format_type(a.atttypid, a.atttypmod) as type
             from pg_attribute a join pg_class c on c.oid = a.attrelid join pg_namespace n on n.oid = c.relnamespace
            where n.nspname = %s and c.relname = %s and a.attnum > 0 and not a.attisdropped""",
        (table.schema, table.relation),
    ).fetchall()
    types = {r["name"]: r["type"] for r in rows}
    missing = [c for c in table.read if c not in types]
    if missing:
        raise PolicyError(f"The policy for '{table.name}' lists missing column(s): {', '.join(missing)}.")
    return types


def stored_columns(conn, table: Table) -> list[str]:
    """Every column that holds its own data, hidden ones too. Generated columns are left out."""
    rows = conn.execute(
        """select a.attname::text as name
             from pg_attribute a join pg_class c on c.oid = a.attrelid join pg_namespace n on n.oid = c.relnamespace
            where n.nspname = %s and c.relname = %s and a.attnum > 0 and not a.attisdropped and a.attgenerated = ''
            order by a.attnum""",
        (table.schema, table.relation),
    ).fetchall()
    return [r["name"] for r in rows]


def hides_columns(conn, table: Table) -> bool:
    """True when a deleted row could not be put back whole, because hidden values are never saved."""
    return bool(set(stored_columns(conn, table)) - set(table.read))


def _as_text(value):
    if value is None or isinstance(value, str):
        return value
    return json.dumps(value)


def typed(value, column_type: str) -> tuple[sql.Composable, object]:
    """A placeholder cast to the column's own type, plus the parameter for it."""
    # The type name comes from format_type() in the database's catalog, never from the agent.
    placeholder = sql.SQL("%s::text::" + column_type.replace("%", "%%"))
    if isinstance(value, list) and column_type.endswith("[]"):
        return sql.SQL("%s::text[]::" + column_type), [_as_text(v) for v in value]
    return placeholder, _as_text(value)


def where_clause(table: Table, types: dict[str, str], filters) -> tuple[sql.Composable, list]:
    table.check_readable([f.column for f in filters])
    parts, params = [], []
    for f in filters:
        column, value = sql.Identifier(f.column), f.value
        if f.op == "is_null":
            if not isinstance(value, bool):
                raise PolicyError("is_null needs true or false as its value.")
            parts.append(sql.SQL("{} is null" if value else "{} is not null").format(column))
            continue
        if value is None:
            raise PolicyError("Use the is_null operator to match empty values.")
        if f.op == "contains":
            escaped = str(value).replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
            parts.append(sql.SQL("{}::text ilike %s").format(column))
            params.append(f"%{escaped}%")
        elif f.op == "in":
            if not isinstance(value, list) or not 1 <= len(value) <= 100:
                raise PolicyError("in needs a list of 1 to 100 values.")
            items = [typed(v, types[f.column]) for v in value]
            parts.append(sql.SQL("{} in ({})").format(column, sql.SQL(", ").join(p for p, _ in items)))
            params += [v for _, v in items]
        else:
            placeholder, param = typed(value, types[f.column])
            parts.append(sql.SQL("{} {} {}").format(column, sql.SQL(COMPARE[f.op]), placeholder))
            params.append(param)
    if not parts:
        return sql.SQL("true"), []
    return sql.SQL(" and ").join(parts), params


def key_clause(table: Table, types: dict[str, str], keys: list[list[str]]) -> tuple[sql.Composable, list]:
    rows, params = [], []
    for key in keys:
        items = [typed(v, types[c]) for c, v in zip(table.key, key, strict=True)]
        rows.append(
            sql.SQL("({})").format(
                sql.SQL(" and ").join(
                    sql.SQL("{} = {}").format(sql.Identifier(c), p) for c, (p, _) in zip(table.key, items)
                )
            )
        )
        params += [v for _, v in items]
    return sql.SQL("({})").format(sql.SQL(" or ").join(rows)), params


def privilege_problems(conn, policy: Policy, role: str) -> list[str]:
    """Ways in which the agent's role can do more than the policy says. Should be empty."""
    me = conn.execute("select rolsuper, rolbypassrls, rolcreaterole from pg_roles where rolname = %s", (role,)).fetchone()
    problems = [f"role {role} has {k}" for k, on in me.items() if on]
    for name in conn.execute(
        "select rolname from pg_roles where rolname <> %s and pg_has_role(%s, oid, 'member')", (role, role)
    ).fetchall():
        problems.append(f"role {role} is a member of {name['rolname']}")
    for t in policy.tables.values():
        rel = conn.execute("select to_regclass(format('%%I.%%I', %s::text, %s::text)) as oid", (t.schema, t.relation)).fetchone()
        if rel["oid"] is None:
            problems.append(f"table {t.name} does not exist or is not visible")
            continue
        can = conn.execute(
            """select has_any_column_privilege(%(r)s, %(t)s::regclass, 'INSERT')
                   or has_any_column_privilege(%(r)s, %(t)s::regclass, 'UPDATE')
                   or has_table_privilege(%(r)s, %(t)s::regclass, 'DELETE')
                   or has_table_privilege(%(r)s, %(t)s::regclass, 'TRUNCATE') as write,
                 array(select attname::text from pg_attribute where attrelid = %(t)s::regclass and attnum > 0
                   and not attisdropped and has_column_privilege(%(r)s, attrelid, attnum, 'SELECT')) as readable""",
            {"r": role, "t": rel["oid"]},
        ).fetchone()
        if can["write"]:
            problems.append(f"{role} can write to {t.name} directly")
        extra = sorted(set(can["readable"]) - set(t.read))
        if extra:
            problems.append(f"{role} can read hidden column(s) of {t.name}: {', '.join(extra)}")
    return problems
