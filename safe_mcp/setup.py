"""One-time setup, run by a person with an admin login: roles, grants and the approval queue."""

import re
import secrets

import psycopg
import yaml
from psycopg import sql

from . import db
from .policy import Policy

SENSITIVE = re.compile(
    r"passw|secret|token|api_?key|hash|salt|ssn|aadhaar|passport|card_?num|cvv|iban|account_?num|otp|private", re.I
)

QUEUE = """
create schema if not exists mcp_gate;
revoke all on schema mcp_gate from public;
create table if not exists mcp_gate.requests (
  id uuid primary key default gen_random_uuid(),
  created_at timestamptz not null default now(),
  expires_at timestamptz not null,
  operation text not null check (operation in ('insert', 'update', 'delete')),
  table_name text not null,
  keys jsonb,
  changes jsonb,
  reason text not null,
  status text not null default 'pending'
    check (status in ('pending', 'approved', 'declined', 'failed', 'withdrawn')),
  decided_at timestamptz,
  note text,
  rows_before jsonb,
  rows_after jsonb
);
alter table mcp_gate.requests add column if not exists undone_at timestamptz;
create table if not exists mcp_gate.tool_calls (
  id bigint generated always as identity primary key,
  at timestamptz not null default now(),
  tool text not null,
  arguments jsonb not null,
  outcome text not null
);
create or replace function mcp_gate.withdraw(request uuid) returns boolean
language plpgsql security definer set search_path = '' as $$
begin
  update mcp_gate.requests set status = 'withdrawn', decided_at = now()
   where id = request and status = 'pending' and expires_at > now();
  return found;
end $$;
revoke all on function mcp_gate.withdraw(uuid) from public;
revoke all on mcp_gate.requests, mcp_gate.tool_calls from public, mcp_reader, mcp_approver;
grant usage on schema mcp_gate to mcp_reader, mcp_approver;
grant select, insert (operation, table_name, keys, changes, reason) on mcp_gate.requests to mcp_reader;
grant insert (tool, arguments, outcome) on mcp_gate.tool_calls to mcp_reader;
grant execute on function mcp_gate.withdraw(uuid) to mcp_reader;
grant select, update (status, decided_at, note, rows_before, rows_after, undone_at) on mcp_gate.requests to mcp_approver;
grant select on mcp_gate.tool_calls to mcp_approver;
"""


def apply(admin: str, policy: Policy, passphrase: str) -> str:
    """Create or refresh everything in one transaction. Returns the agent's connection string."""
    password = secrets.token_urlsafe(32)
    with db.connect(admin) as conn:
        for role, pw in ((db.READER, password), (db.APPROVER, passphrase)):
            exists = conn.execute("select 1 from pg_roles where rolname = %s", (role,)).fetchone()
            # Hash here so the plain password never reaches the server or its logs.
            hashed = conn.pgconn.encrypt_password(pw.encode(), role.encode(), b"scram-sha-256").decode()
            conn.execute(
                sql.SQL("{} role {} login password {}").format(
                    sql.SQL("alter" if exists else "create"), sql.Identifier(role), sql.Literal(hashed)
                )
            )
        _revoke_old_grants(conn)
        conn.execute(QUEUE)
        conn.execute(
            sql.SQL("alter table mcp_gate.requests alter column expires_at set default now() + {} * interval '1 minute'")
            .format(sql.Literal(policy.request_ttl_minutes))
        )
        for table in policy.tables.values():
            _grant(conn, table)
        problems = db.privilege_problems(conn, policy, db.READER)
        if problems:
            raise SystemExit("Setup stopped and nothing was changed, because:\n- " + "\n- ".join(problems))
    if db.accepts_any_password(admin, db.APPROVER):
        raise SystemExit(
            "This database accepts any password ('trust' in pg_hba.conf), so approvals could be bypassed.\n"
            "Change 'trust' to 'scram-sha-256' there, reload Postgres, and run setup again."
        )
    return db.with_login(admin, db.READER, password)


def _revoke_old_grants(conn):
    """Start clean, so removing something from the policy really removes access."""
    granted = conn.execute(
        """select distinct n.nspname as schema, c.relname as name
             from pg_class c join pg_namespace n on n.oid = c.relnamespace
             left join pg_attribute a on a.attrelid = c.oid
             cross join lateral (select grantee from aclexplode(c.relacl)
                                 union select grantee from aclexplode(a.attacl)) g
             join pg_roles r on r.oid = g.grantee
            where r.rolname = any(%s) and c.relkind in ('r', 'p', 'v', 'm', 'f')""",
        ([db.READER, db.APPROVER],),
    ).fetchall()
    for row in granted:
        conn.execute(
            sql.SQL("revoke all on {} from mcp_reader, mcp_approver").format(sql.Identifier(row["schema"], row["name"]))
        )


def _grant(conn, t):
    def columns(names):
        return sql.SQL(", ").join(map(sql.Identifier, names))

    rel, both = db.relation(t), sql.SQL("mcp_reader, mcp_approver")
    db.column_types(conn, t)  # fails clearly if the policy names a missing column
    conn.execute(sql.SQL("grant usage on schema {} to {}").format(sql.Identifier(t.schema), both))
    conn.execute(sql.SQL("grant select ({}) on {} to {}").format(columns(t.read), rel, both))
    if t.insert:
        conn.execute(sql.SQL("grant insert ({}) on {} to mcp_approver").format(columns(t.insert), rel))
        for c in t.read:  # serial columns need their sequence; identity columns do not
            seq = conn.execute(
                "select pg_get_serial_sequence(format('%%I.%%I', %s::text, %s::text), %s) as s", (t.schema, t.relation, c)
            ).fetchone()["s"]
            if seq:
                conn.execute(sql.SQL("grant usage on sequence {} to mcp_approver").format(sql.SQL(seq)))
    if t.update:
        conn.execute(sql.SQL("grant update ({}) on {} to mcp_approver").format(columns(t.update), rel))
    if t.delete or (t.insert and t.key):  # undoing an insert deletes the added row
        conn.execute(sql.SQL("grant delete on {} to mcp_approver").format(rel))
    if t.delete and not db.hides_columns(conn, t):  # undoing a delete puts the whole row back
        conn.execute(sql.SQL("grant insert ({}) on {} to mcp_approver").format(columns(t.read), rel))
    rls = conn.execute(
        "select relrowsecurity as on from pg_class where oid = to_regclass(format('%%I.%%I', %s::text, %s::text))",
        (t.schema, t.relation),
    ).fetchone()["on"]
    if rls:  # on by default for Supabase tables; without a policy these roles would see no rows
        for name, command, role in (("mcp_gate_read", "select", "mcp_reader"), ("mcp_gate_all", "all", "mcp_approver")):
            conn.execute(sql.SQL("drop policy if exists {} on {}").format(sql.Identifier(name), rel))
            conn.execute(
                sql.SQL("create policy {} on {} for {} to {} using (true)").format(
                    sql.Identifier(name), rel, sql.SQL(command), sql.SQL(role)
                )
            )


def draft_policy(admin: str) -> tuple[str, list[str]]:
    """A read-only starting policy from the real schema, leaving out columns that look sensitive."""
    with db.connect(admin) as conn:
        rows = conn.execute(
            """select c.relname as table, a.attname as column,
                      coalesce(a.attnum = any(i.indkey), false) as is_key
                 from pg_class c join pg_namespace n on n.oid = c.relnamespace
                 join pg_attribute a on a.attrelid = c.oid and a.attnum > 0 and not a.attisdropped
                 left join pg_index i on i.indrelid = c.oid and i.indisprimary
                where n.nspname = 'public' and c.relkind in ('r', 'p') and not c.relispartition
                order by c.relname, a.attnum"""
        ).fetchall()
    tables, left_out = {}, []
    for r in rows:
        t = tables.setdefault(r["table"], {"description": "", "key": [], "read": []})
        if r["is_key"]:
            t["key"].append(r["column"])
        if SENSITIVE.search(r["column"]) and not r["is_key"]:
            left_out.append(f"{r['table']}.{r['column']}")
        else:
            t["read"].append(r["column"])
    text = "# Drafted from your database. Read-only until you add insert, update or delete.\n"
    text += "# Review every column: names alone cannot show what is private.\n"
    return text + yaml.safe_dump({"tables": tables}, sort_keys=False), left_out
