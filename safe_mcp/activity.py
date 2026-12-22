"""The activity dashboard: what the agent read, what it proposed, and what the person decided.

The agent's side wrote the log and the requests, so every value here is untrusted: it may be hostile text or
have the wrong shape. Everything is escaped, long values are cut, and a malformed entry never breaks the page.
"""

import json
from html import escape

from . import execute
from .policy import Policy

CHANGES_PER_PAGE = 20
CALLS_SHOWN = 50

STATUS = {
    "pending": ("Waiting for you", ""),
    "expired": ("Expired", ""),
    "withdrawn": ("Withdrawn by the agent", ""),
    "approved": ("Approved", "good"),
    "declined": ("Declined", "bad"),
    "failed": ("Rejected by the database", "bad"),
    "undone": ("Undone", ""),
}
WORDS = {
    "eq": "is", "ne": "is not", "lt": "is below", "lte": "is at most", "gt": "is above", "gte": "is at least",
    "contains": "contains", "in": "is one of",
}  # fmt: skip
UNDO_MEANS = {
    "update": "Puts the old values back.",
    "insert": "Removes the row that was added.",
    "delete": "Puts what was deleted back.",
}


def cell(value, limit: int | None = None) -> str:
    if value is None:
        return '<span class="quiet">empty</span>'
    text = value if isinstance(value, str) else json.dumps(value, ensure_ascii=False)
    if limit and len(text) > limit:
        text = text[:limit] + "… [cut]"
    return f"<bdi>{escape(text)}</bdi>"  # bdi: right-to-left tricks in one value cannot reorder the text around it


def render(conn, policy: Policy, csrf_field: str, skip: int) -> str:
    ready = conn.execute(
        """select has_table_privilege('mcp_gate.tool_calls', 'select') as calls,
                  exists (select 1 from pg_attribute where attrelid = 'mcp_gate.requests'::regclass
                             and attname = 'undone_at' and not attisdropped) as undo"""
    ).fetchone()
    requests = conn.execute(
        """select *, case when status = 'pending' and expires_at <= now() then 'expired' else status end as shown
             from mcp_gate.requests order by created_at desc, id limit %s offset %s""",
        (CHANGES_PER_PAGE + 1, skip),
    ).fetchall()
    older = len(requests) > CHANGES_PER_PAGE
    notes: dict = {}
    changes = "".join(_change(conn, policy, r, csrf_field, ready["undo"], notes) for r in requests[:CHANGES_PER_PAGE])
    setup = (
        ""
        if ready["calls"] and ready["undo"]
        else "<p class=\"alert\">Run 'safe-mcp init' again to turn on undo and the list of what the agent read.</p>"
    )
    links = (f'<a href="/activity?skip={max(skip - CHANGES_PER_PAGE, 0)}">Newer changes</a> ' if skip else "") + (
        f'<a href="/activity?skip={skip + CHANGES_PER_PAGE}">Older changes</a>' if older else ""
    )
    return f"""{setup}{_totals(conn, ready)}
    <section><h2>What the agent proposed, and what you decided</h2>
    {changes or "<p>No changes proposed yet.</p>"}{f"<p>{links}</p>" if links else ""}</section>
    {_calls(conn) if ready["calls"] and not skip else ""}"""


def _totals(conn, ready: dict) -> str:
    n = conn.execute(
        """select count(*) as proposed, count(*) filter (where status = 'approved') as approved,
                  count(*) filter (where status = 'declined') as declined,
                  count(*) filter (where to_jsonb(r) ->> 'undone_at' is not null) as undone from mcp_gate.requests r"""
    ).fetchone()
    tiles = [("Proposed", n["proposed"]), ("Approved", n["approved"]), ("Declined", n["declined"]), ("Undone later", n["undone"])]
    if ready["calls"]:
        c = conn.execute(
            """select count(*) filter (where outcome = 'ok' and tool in ('query_rows', 'count_rows')) as reads,
                      count(*) filter (where outcome = 'refused') as refused from mcp_gate.tool_calls"""
        ).fetchone()
        tiles = [("Reads", c["reads"]), ("Refused calls", c["refused"]), *tiles]
    return '<dl class="tiles">' + "".join(f"<div><dt>{k}</dt><dd>{v:,}</dd></div>" for k, v in tiles) + "</dl>"


def _when(moment) -> str:
    return moment.astimezone().strftime("%d %b %Y, %H:%M")  # this computer's own time zone


def _change(conn, policy: Policy, r: dict, csrf_field: str, can_undo: bool, notes: dict) -> str:
    undone = r.get("undone_at")
    label, tone = STATUS["undone" if undone else r["shown"]]
    steps = [f"Proposed {_when(r['created_at'])}"]
    if r["decided_at"]:
        steps.append(f"{STATUS[r['status']][0]} {_when(r['decided_at'])}")
    if undone:
        steps.append(f"Undone {_when(undone)}")
    undo = ""
    if r["status"] == "approved" and not undone and can_undo:
        why, triggers = _undo_notes(conn, policy, r, notes)
        if why:
            undo = f'<p class="quiet">Cannot be undone here. {escape(why)}</p>'
        else:
            undo = f"""<form method="post" action="/requests/{r["id"]}/undo">{csrf_field}
            <button>Undo this {r["operation"]}</button> <span class="quiet">{UNDO_MEANS[r["operation"]]} {escape(triggers)}</span></form>"""
    note = f"<p>Note: {cell(r['note'], 500)}</p>" if r["note"] else ""
    return f"""<article data-change="{r["id"]}"><h3>{r["operation"].capitalize()} {cell(r["table_name"], 100)}
    <span class="badge {tone}">{label}</span></h3><p class="quiet">{" · ".join(steps)}</p>
    <p>The agent's reason: “{cell(r["reason"], 500)}”</p>{note}{_values(policy, r)}{undo}</article>"""


def _undo_notes(conn, policy: Policy, r: dict, notes: dict) -> tuple[str | None, str]:
    """Whether undo is possible, asking the database once per kind of change rather than once per change."""
    table = policy.tables.get(r["table_name"])
    if not table:
        return "The table is no longer in the policy.", ""
    saved = (r["rows_before"] or r["rows_after"] or [{}])[0]
    kind = (table.name, r["operation"], frozenset(r["changes"] or {}), frozenset(saved), len(r["keys"] or []) > 1)
    if kind not in notes:
        why = execute.undo_blocker(conn, table, r)
        triggers = "" if why else " ".join(execute.side_effects(conn, table, "update"))
        notes[kind] = why, triggers and triggers + ". Undo does not reverse what they did."
    return notes[kind]


def _values(policy: Policy, r: dict) -> str:
    """The rows as saved when the change ran, or the proposed values if it did not run."""
    try:
        op, changes, table = r["operation"], r["changes"] or {}, policy.tables.get(r["table_name"])
        before, after = r["rows_before"] or [], r["rows_after"] or []
        key = list(table.key) if table else []
        if op == "delete" and before:
            head = list(before[0])
            rows = [[f"<del>{cell(v, 300)}</del>" for v in row.values()] for row in before]
        elif op == "insert":
            row = after[0] if after else changes
            head, rows = list(row), [[f"<ins>{cell(v, 300)}</ins>" for v in row.values()]] if row else []
        elif before:
            head = [c for c in before[0] if c in key or c in changes]
            old = {tuple(b[k] for k in key): b for b in before}
            rows = []
            for a in after:
                b = before[0] if len(before) == 1 else old.get(tuple(a[k] for k in key), {})
                rows.append([
                    f"<del>{cell(b.get(c), 300)}</del> → <ins>{cell(a[c], 300)}</ins>" if c in changes else cell(a[c], 300)
                    for c in head
                ])  # fmt: skip
        else:  # not run: only the keys and the proposed values are known
            head = [*key, *(c for c in changes if c not in key)]
            rows = [
                [*(cell(v, 300) for v in k), *(f"→ <ins>{cell(v, 300)}</ins>" for c, v in changes.items() if c not in key)]
                for k in r["keys"] or []
            ]
        if not head or not rows:
            return ""
        return _table([escape(str(c)[:100]) for c in head], rows)
    except (TypeError, KeyError, AttributeError, IndexError, ValueError):
        return f'<p class="alert">This request is malformed.</p><p>{cell([r["keys"], r["changes"]], 300)}</p>'


def _calls(conn) -> str:
    calls = conn.execute(
        """select at, tool, outcome, case when length(arguments::text) <= 20000 then arguments end as arguments
             from mcp_gate.tool_calls
            where not (outcome = 'ok' and tool in ('request_insert', 'request_update', 'request_delete', 'withdraw_request'))
            order by id desc limit %s""",
        (CALLS_SHOWN,),
    ).fetchall()
    result = {"ok": "Allowed", "refused": '<strong class="alert">Refused</strong>'}
    rows = [
        [_when(c["at"]), *_describe(c["tool"], c["arguments"], c["outcome"] == "ok"), result.get(c["outcome"], "Error")]
        for c in calls
    ]
    return f"""<section><h2>What the agent read</h2>
    <p class="quiet">The latest {CALLS_SHOWN} calls, including any that safe-mcp refused. Proposals that went through are listed above.</p>
    {_table(["When", "What", "Details", "Result"], rows) if rows else "<p>Nothing yet.</p>"}</section>"""


def _describe(tool: str, args, ok: bool) -> tuple[str, str]:
    """Plain words for one logged call. Falls back to the raw arguments if they do not look as expected."""
    try:
        if args is None:
            return cell(tool, 60), "The arguments are too long to show."
        table = cell(args.get("table"), 100)
        what = {
            "query_rows": f"{'Read' if ok else 'Tried to read'} rows of {table}",
            "count_rows": f"{'Counted' if ok else 'Tried to count'} rows of {table}",
            "describe_table": f"{'Looked' if ok else 'Tried to look'} at the columns of {table}",
            "list_tables": "Listed the tables",
            "get_request": "Checked on a request",
            "request_insert": f"Tried to add to {table}",
            "request_update": f"Tried to update {table}",
            "request_delete": f"Tried to delete from {table}",
            "withdraw_request": "Tried to withdraw a request",
        }.get(tool, cell(tool, 60))
        parts = []
        if args.get("columns"):
            parts.append("Columns: " + cell(", ".join(args["columns"]), 300))
        if args.get("where"):
            parts.append("Where " + " and ".join(_condition(f) for f in args["where"][:10]))
        if args.get("order_by"):
            parts.append("Sorted by " + cell(", ".join(s["column"] for s in args["order_by"]), 200))
        if args.get("group_by"):
            parts.append("For each " + cell(args["group_by"], 100))
        for name in ("changes", "values"):
            if args.get(name):
                parts.append("New values: " + cell(args[name], 300))
        if tool == "query_rows" and args.get("limit"):
            parts.append("Asked for up to " + cell(args["limit"], 20) + " rows")
        return what, "<br>".join(parts)
    except (TypeError, KeyError, AttributeError):
        return cell(tool, 60), cell(args, 300)


def _condition(f: dict) -> str:
    if f["op"] == "is_null":
        return f"{cell(f['column'], 100)} is {'' if f['value'] else 'not '}empty"
    return f"{cell(f['column'], 100)} {WORDS.get(f['op']) or cell(f['op'], 20)} {cell(f['value'], 150)}"


def _table(head: list[str], rows: list[list[str]]) -> str:
    """Takes HTML that is already escaped."""
    body = "".join("<tr>" + "".join(f"<td>{v}</td>" for v in row) + "</tr>" for row in rows)
    return f'<div class="scroll"><table><tr>{"".join(f"<th>{h}</th>" for h in head)}</tr>{body}</table></div>'
