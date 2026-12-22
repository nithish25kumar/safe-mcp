"""Preview, carry out and undo one approved change, as the approver role.

The request row was written by the agent's side, so nothing in it is trusted: the policy is checked again,
the current rows are read fresh, and the change runs only if they are still exactly what the person saw.
"""

import hashlib
import json

import psycopg
from psycopg import sql

from . import db
from .policy import Policy, PolicyError, Table


RUN_INIT = "Undo is not set up on this database yet. Run 'safe-mcp init' again to turn it on."


class Changed(Exception):
    """The rows or the request are no longer what the person was shown."""


def preview(conn, policy: Policy, request: dict) -> dict:
    """What this request would do right now, with a fingerprint of exactly that."""
    table = policy.table(request["table_name"])
    changes, keys = request["changes"] or {}, request["keys"] or []
    if not isinstance(changes, dict) or not isinstance(keys, list) or not all(
        isinstance(k, list) and len(k) == len(table.key) for k in keys
    ):
        raise PolicyError("The request is malformed.")
    table.check_change(request["operation"], changes)
    types = db.column_types(conn, table)
    before = []
    if request["operation"] != "insert":
        if not 1 <= len(keys) <= policy.max_change_rows:
            raise PolicyError(f"This touches {len(keys)} rows; the limit is {policy.max_change_rows}.")
        before = _rows(conn, table, types, keys)
        if len(before) != len(keys):
            raise PolicyError(f"Only {len(before)} of the {len(keys)} rows still exist.")
    shown = {"id": str(request["id"]), "op": request["operation"], "table": table.name, "changes": changes, "before": before}
    warnings = side_effects(conn, table, request["operation"])
    return {
        "before": before,
        "changes": changes,
        "warnings": warnings,
        "fingerprint": hashlib.sha256(json.dumps(shown | {"w": warnings}, sort_keys=True).encode()).hexdigest(),
    }


def approve(conninfo: str, policy: Policy, request_id: str, fingerprint: str, note: str) -> str:
    """Run the change and record it in one transaction. Returns the final status."""
    try:
        # Repeatable read: if any of these rows changes under us, Postgres aborts instead of overwriting.
        with db.transaction(conninfo, policy, "isolation level repeatable read") as conn:
            request = _claim(conn, request_id)
            plan = preview(conn, policy, request)
            if plan["fingerprint"] != fingerprint:
                raise Changed("The data changed after this page loaded. Check the new values and decide again.")
            after = _run(conn, policy.table(request["table_name"]), request)
            _decide(conn, request_id, "approved", note, plan["before"], after)
        return "approved"
    except psycopg.errors.SerializationFailure:
        raise Changed("The data changed while this was running. Nothing was changed; decide again.") from None
    except psycopg.errors.QueryCanceled:
        raise Changed("The change took too long and was undone. You can try again.") from None
    except psycopg.errors.InsufficientPrivilege:
        raise Changed("The approver login may not do this. If you edited the policy, run 'safe-mcp init' again.") from None
    except (psycopg.errors.IntegrityError, psycopg.errors.DataError, psycopg.errors.RaiseException) as e:
        # The database itself said no, for example a duplicate email. Everything was rolled back.
        with db.transaction(conninfo, policy) as conn:
            _claim(conn, request_id)
            _decide(conn, request_id, "failed", f"Rejected by the database: {e.diag.message_primary}")
        return "failed"


def decline(conninfo: str, policy: Policy, request_id: str, note: str) -> None:
    with db.transaction(conninfo, policy) as conn:
        _claim(conn, request_id)
        _decide(conn, request_id, "declined", note)


def undo(conninfo: str, policy: Policy, request_id: str) -> None:
    """Put the rows of an approved change back as they were, or raise Changed and leave everything alone."""
    try:
        with db.transaction(conninfo, policy, "isolation level repeatable read") as conn:
            request = conn.execute(
                "select * from mcp_gate.requests where id = %s::text::uuid for update", (request_id,)
            ).fetchone()
            if not request or request["status"] != "approved":
                raise Changed("Only an approved change can be undone.")
            if "undone_at" not in request:
                raise Changed(RUN_INIT)
            if request["undone_at"]:
                raise Changed("This change was already undone.")
            table = policy.table(request["table_name"])
            if why := undo_blocker(conn, table, request):
                raise Changed(why)
            _reverse(conn, table, request)
            conn.execute("update mcp_gate.requests set undone_at = now() where id = %s::text::uuid", (request_id,))
    except psycopg.errors.SerializationFailure:
        raise Changed("The data changed while this was running. Nothing was undone; try again.") from None
    except psycopg.errors.QueryCanceled:
        raise Changed("The undo took too long, so nothing was changed. You can try again.") from None
    except psycopg.errors.InsufficientPrivilege:
        raise Changed("The approver login may not undo this. Run 'safe-mcp init' again, then try once more.") from None
    except (psycopg.errors.IntegrityError, psycopg.errors.DataError, psycopg.errors.RaiseException) as e:
        raise Changed(f"The database rejected the undo, so nothing was changed: {e.diag.message_primary}") from None


def undo_blocker(conn, table: Table, request: dict) -> str | None:
    """Why this change can never be put back completely, or None. Also used before approval, when no rows are saved."""
    operation = request["operation"]
    try:
        table.check_change(operation, request["changes"] or {})
    except PolicyError:
        return "The policy no longer allows this kind of change."
    if not table.key:
        return "The policy lists no key for this table, so the row cannot be found again."
    saved = (request["rows_before"] or []) + (request["rows_after"] or [])
    if any(set(row) != set(table.read) for row in saved):
        return "The policy lists different columns now than when this was approved."
    if operation == "update":
        if len(request["keys"] or []) > 1 and set(table.key) & set(request["changes"]):
            return "It changed the key of several rows, so they cannot be matched up again."
        return None
    if operation == "delete" and db.hides_columns(conn, table):
        return "This table has columns the policy hides. Their values are not saved, so the rows would come back incomplete."
    if linked := _linked(conn, table):
        names = ", ".join(r["name"] for r in linked)
        if operation == "insert":
            return f"Removing the row could also change rows linked to it in {names}."
        return f"Rows linked to it in {names} change with it, and those are not saved."
    return None


def _reverse(conn, table: Table, request: dict) -> None:
    operation, types = request["operation"], db.column_types(conn, table)
    before, after = request["rows_before"] or [], request["rows_after"] or []

    def key(row):
        return [row[c] for c in table.key]

    if operation == "delete":
        if _rows(conn, table, types, [key(r) for r in before]):
            raise Changed("A row with the same key exists again, so nothing was undone.")
        restore, stored = list(table.read), db.stored_columns(conn, table)
        columns = [c for c in restore if c in stored]
        for row in before:
            items = [db.typed(row[c], types[c]) for c in columns]
            conn.execute(
                sql.SQL("insert into {} ({}) overriding system value values ({})").format(
                    db.relation(table),
                    sql.SQL(", ").join(map(sql.Identifier, columns)),
                    sql.SQL(", ").join(p for p, _ in items),
                ),
                [v for _, v in items],
            )
    else:
        now = _rows(conn, table, types, [key(r) for r in after])
        if sorted(now, key=key) != sorted(after, key=key):
            raise Changed("The data has changed since you approved this, so undoing it could overwrite newer values. Nothing was undone.")
        if operation == "insert":
            clause, params = db.key_clause(table, types, [key(r) for r in after])
            done = conn.execute(sql.SQL("delete from {} where {}").format(db.relation(table), clause), params).rowcount
            if done != len(after):
                raise Changed("The database did not remove the row. Nothing was undone.")
            return
        restore = list(request["changes"])
        old = {tuple(key(r)): r for r in before}
        for row in after:
            # Only a single row can have a changed key; undo_blocker refuses the rest.
            target = before[0] if len(before) == 1 else old[tuple(key(row))]
            items = [db.typed(target[c], types[c]) for c in restore]
            clause, params = db.key_clause(table, types, [key(row)])
            conn.execute(
                sql.SQL("update {} set {} where {}").format(
                    db.relation(table),
                    sql.SQL(", ").join(
                        sql.SQL("{} = {}").format(sql.Identifier(c), p) for c, (p, _) in zip(restore, items)
                    ),
                    clause,
                ),
                [v for _, v in items] + params,
            )
    # Read the rows back: a trigger, for example, could have stored something else.
    now = _rows(conn, table, types, [key(r) for r in before])
    if [[r[c] for c in restore] for r in sorted(now, key=key)] != [[r[c] for c in restore] for r in sorted(before, key=key)]:
        raise Changed("The database did not put the old values back exactly. Nothing was undone.")


def _claim(conn, request_id: str) -> dict:
    request = conn.execute(
        "select *, expires_at <= now() as expired from mcp_gate.requests where id = %s::text::uuid for update", (request_id,)
    ).fetchone()
    if not request or request["status"] != "pending":
        raise Changed("This request was already decided or withdrawn.")
    if request["expired"]:
        raise Changed("This request has expired. The agent has to ask again.")
    return request


def _decide(conn, request_id, status, note, before=None, after=None):
    conn.execute(
        """update mcp_gate.requests set status = %s, decided_at = now(), note = %s, rows_before = %s, rows_after = %s
            where id = %s::text::uuid""",
        (status, note or None, json.dumps(before) if before else None, json.dumps(after) if after else None, request_id),
    )


def _text_columns(table: Table) -> sql.Composable:
    return sql.SQL(", ").join(sql.SQL("{0}::text as {0}").format(sql.Identifier(c)) for c in table.read)


def _rows(conn, table, types, keys) -> list[dict]:
    clause, params = db.key_clause(table, types, keys)
    order = sql.SQL(", ").join(sql.Identifier(table.relation, c) for c in table.key)
    return conn.execute(
        sql.SQL("select {} from {} where {} order by {}").format(_text_columns(table), db.relation(table), clause, order),
        params,
    ).fetchall()


def _run(conn, table, request) -> list[dict]:
    types = db.column_types(conn, table)
    columns = list(request["changes"] or {})
    items = [db.typed(request["changes"][c], types[c]) for c in columns]
    values = [v for _, v in items]
    if request["operation"] == "insert":
        return conn.execute(
            sql.SQL("insert into {} ({}) values ({}) returning {}").format(
                db.relation(table),
                sql.SQL(", ").join(map(sql.Identifier, columns)),
                sql.SQL(", ").join(p for p, _ in items),
                _text_columns(table),
            ),
            values,
        ).fetchall()
    clause, params = db.key_clause(table, types, request["keys"])
    if request["operation"] == "update":
        assignments = sql.SQL(", ").join(
            sql.SQL("{} = {}").format(sql.Identifier(c), p) for c, (p, _) in zip(columns, items)
        )
        cur = conn.execute(
            sql.SQL("update {} set {} where {} returning {}").format(
                db.relation(table), assignments, clause, _text_columns(table)
            ),
            values + params,
        )
    else:
        cur = conn.execute(sql.SQL("delete from {} where {}").format(db.relation(table), clause), params)
    if cur.rowcount != len(request["keys"]):
        raise Changed(f"Expected {len(request['keys'])} rows but found {cur.rowcount}. Nothing was changed.")
    return cur.fetchall() if request["operation"] == "update" else []


def _linked(conn, table: Table) -> list[dict]:
    """Tables whose rows the database deletes or clears when a row here is deleted."""
    return conn.execute(
        """select conrelid::regclass::text as name, confdeltype::text as rule from pg_constraint
            where contype = 'f' and confrelid = to_regclass(format('%%I.%%I', %s::text, %s::text))
              and confdeltype in ('c', 'n', 'd') order by 1""",
        (table.schema, table.relation),
    ).fetchall()


def side_effects(conn, table: Table, operation: str) -> list[str]:
    oid = "to_regclass(format('%%I.%%I', %s::text, %s::text))"
    where = (table.schema, table.relation)
    notes = []
    if operation == "delete":
        linked = _linked(conn, table)
        if linked and not table.allow_cascade:
            names = ", ".join(r["name"] for r in linked)
            raise PolicyError(f"Deleting from '{table.name}' would also change linked rows in {names}. Not allowed by the policy.")
        notes += [
            f"Linked rows in {r['name']} will also be {'deleted' if r['rule'] == 'c' else 'cleared'}." for r in linked
        ]
    triggers = conn.execute(
        f"select tgname::text as name from pg_trigger where tgrelid = {oid} and not tgisinternal and tgenabled <> 'D' order by 1",
        where,
    ).fetchall()
    if triggers:
        notes.append("This table has triggers that may do more: " + ", ".join(t["name"] for t in triggers))
    return notes
