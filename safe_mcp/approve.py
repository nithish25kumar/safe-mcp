"""The approval page. A separate process that a person runs and signs in to.

It stores no credentials: the passphrase the person types is the database password of the only role that can
write. The agent cannot approve through this page or go around it without that passphrase.
"""

import secrets
import time
from html import escape

import psycopg
from starlette.applications import Starlette
from starlette.middleware import Middleware
from starlette.middleware.trustedhost import TrustedHostMiddleware
from starlette.requests import Request
from starlette.responses import HTMLResponse, RedirectResponse
from starlette.routing import Route

from . import activity, db, execute
from .activity import cell as _cell
from .policy import Policy, PolicyError

SESSION_SECONDS = 30 * 60
LOCK_SECONDS = 30
COOKIE = "safe_mcp_approver"

STYLE = """
:root { color-scheme: light dark; --line: light-dark(#d5d9df, #3a404a); --soft: light-dark(#f4f6f8, #1d2127);
  --bad: light-dark(#b3261e, #ff8f86); --good: light-dark(#146c3a, #7fd6a1); --main: light-dark(#1f4fbf, #3d6fe0) }
* { box-sizing: border-box }
body { font: 16px/1.5 system-ui, sans-serif; max-width: 960px; margin: 0 auto; padding: 24px 16px 64px }
header { display: flex; justify-content: space-between; align-items: center; gap: 16px }
h1 { font-size: 24px } h2 { font-size: 18px; margin: 0 } section { border-top: 1px solid var(--line); padding: 24px 0 }
.scroll { overflow-x: auto; margin: 16px 0 } table { border-collapse: collapse; font-size: 14px }
th, td { text-align: left; padding: 6px 12px; border: 1px solid var(--line); vertical-align: top; max-width: 320px; overflow-wrap: break-word }
th { background: var(--soft); white-space: nowrap } del { color: var(--bad) } ins { color: var(--good); text-decoration: none; font-weight: 600 }
.gone td { color: var(--bad) } .alert { color: var(--bad); font-weight: 600 } .quiet { opacity: .75; font-size: 14px }
input { font: inherit; padding: 8px 10px; border: 1px solid var(--line); border-radius: 6px; width: 100%; max-width: 420px; display: block; margin: 4px 0 12px }
button { font: inherit; padding: 8px 16px; border-radius: 6px; border: 1px solid var(--line); background: transparent; color: inherit; cursor: pointer }
nav { display: flex; gap: 16px } nav a[aria-current] { color: inherit; font-weight: 600; text-decoration: none } a { color: light-dark(#1f4fbf, #8fb0ff) }
.tiles { display: grid; grid-template-columns: repeat(auto-fit, minmax(130px, 1fr)); gap: 12px; margin: 16px 0 24px }
.tiles div { border: 1px solid var(--line); border-radius: 8px; padding: 12px 16px } .tiles dt { font-size: 14px; opacity: .75 }
.tiles dd { margin: 0; font-size: 28px; font-weight: 600 } h3 { font-size: 16px; margin: 0 }
article { border: 1px solid var(--line); border-radius: 8px; padding: 16px; margin: 16px 0 } article p { margin: 8px 0 }
.badge { font-size: 13px; font-weight: 600; border: 1px solid currentColor; border-radius: 99px; padding: 2px 10px; margin-left: 8px }
.badge.good { color: var(--good) } .badge.bad { color: var(--bad) }
button.yes { background: var(--main); border-color: var(--main); color: #fff } button.danger { background: #b3261e; border-color: #b3261e; color: #fff }
"""


def build(reader_conninfo: str, policy: Policy) -> Starlette:
    sessions: dict[str, dict] = {}
    login = {"failures": 0, "locked_until": 0.0}

    def page(title: str, body: str, status=200) -> HTMLResponse:
        return HTMLResponse(
            f'<!doctype html><html lang="en"><meta charset="utf-8"><title>{escape(title)}</title>'
            f'<meta name="viewport" content="width=device-width"><style>{STYLE}</style><body>{body}',
            status_code=status,
            headers={
                "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; "
                "frame-ancestors 'none'; base-uri 'none'",
                "Cache-Control": "no-store",
                "Referrer-Policy": "same-origin",
            },
        )

    def session(request: Request) -> dict | None:
        found = sessions.get(request.cookies.get(COOKIE, ""))
        if not found or found["until"] < time.monotonic():
            return None
        found["until"] = time.monotonic() + SESSION_SECONDS
        return found

    def sign_in_page(message="", status=200):
        alert = f'<p class="alert" role="alert">{escape(message)}</p>' if message else ""
        return page(
            "Sign in to approve changes",
            f"""<h1>Sign in to approve changes</h1>{alert}<form method="post" action="/login">
            <label>Approver passphrase<input type="password" name="passphrase" required autofocus></label>
            <button class="yes">Sign in</button></form>""",
            status,
        )

    async def sign_in(request: Request):
        form = await request.form()
        if time.monotonic() < login["locked_until"]:
            return sign_in_page("Too many wrong passphrases. Wait 30 seconds and try again.", 429)
        conninfo = db.with_login(reader_conninfo, db.APPROVER, str(form.get("passphrase", "")) or "-")
        try:
            db.connect(conninfo).close()
        except psycopg.OperationalError as e:
            if "authentication" not in str(e):
                return sign_in_page("Could not reach the database. Check that it is running.", 503)
            login["failures"] += 1
            if login["failures"] >= 5:
                login.update(failures=0, locked_until=time.monotonic() + LOCK_SECONDS)
            return sign_in_page("That passphrase is not right.", 401)
        login["failures"] = 0
        token = secrets.token_urlsafe(32)
        sessions[token] = {
            "conninfo": conninfo,
            "csrf": secrets.token_urlsafe(32),
            "until": time.monotonic() + SESSION_SECONDS,
            "message": "",
        }
        response = RedirectResponse("/", 303)
        response.set_cookie(COOKIE, token, httponly=True, samesite="strict")
        return response

    async def sign_out(request: Request):
        s = session(request)
        if s and secrets.compare_digest(str((await request.form()).get("csrf", "")), s["csrf"]):
            del sessions[request.cookies[COOKIE]]
        return RedirectResponse("/", 303)

    def signed_in_page(s: dict, title: str, here: str, body: str) -> HTMLResponse:
        message, s["message"] = s["message"], ""
        links = "".join(
            f'<a href="{href}"{" aria-current=page" if href == here else ""}>{name}</a>'
            for href, name in (("/", "Approvals"), ("/activity", "Activity"))
        )
        return page(
            title,
            f"""<header><nav>{links}</nav><form method="post" action="/logout">{_csrf(s["csrf"])}<button>Sign out</button></form>
            </header><h1>{escape(title)}</h1>
            {f'<p role="status"><strong>{escape(message)}</strong></p>' if message else ""}{body}""",
        )

    async def home(request: Request):
        s = session(request)
        if not s:
            return sign_in_page()
        with db.transaction(s["conninfo"], policy) as conn:
            waiting = conn.execute(
                "select * from mcp_gate.requests where status = 'pending' and expires_at > now() order by created_at"
            ).fetchall()
            items = "".join(_request(conn, policy, r, s["csrf"]) for r in waiting)
        nothing = "<p>Nothing to decide. Reload this page after an agent proposes a change.</p>"
        return signed_in_page(s, f"{len(waiting)} waiting for approval", "/", items or nothing)

    async def show_activity(request: Request):
        s = session(request)
        if not s:
            return sign_in_page(status=401)
        skip = request.query_params.get("skip", "")
        skip = int(skip) if skip.isascii() and skip.isdigit() and len(skip) < 9 else 0
        with db.transaction(s["conninfo"], policy, "read only") as conn:
            body = activity.render(conn, policy, _csrf(s["csrf"]), skip)
        return signed_in_page(s, "Activity", "/activity", body)

    async def undo(request: Request):
        s = session(request)
        if not s:
            return sign_in_page("Sign in again to undo.", 401)
        if not secrets.compare_digest(str((await request.form()).get("csrf", "")), s["csrf"]):
            return page("Not accepted", "<h1>Not accepted</h1><p>Open the activity page and undo there.</p>", 403)
        try:
            execute.undo(s["conninfo"], policy, str(request.path_params["id"]))
            s["message"] = "Undone. The data is back as it was before the change."
        except (execute.Changed, PolicyError) as e:
            s["message"] = str(e)
        return RedirectResponse("/activity", 303)

    async def decide(request: Request):
        s = session(request)
        if not s:
            return sign_in_page("Sign in again to decide.", 401)
        form = {k: str(v) for k, v in (await request.form()).items()}
        if not secrets.compare_digest(form.get("csrf", ""), s["csrf"]):
            return page("Not accepted", "<h1>Not accepted</h1><p>Open the approval page and decide there.</p>", 403)
        request_id, note = request.path_params["id"], form.get("note", "")[:500]
        try:
            if form.get("decision") == "approve":
                result = execute.approve(s["conninfo"], policy, str(request_id), form.get("fingerprint", ""), note)
                s["message"] = (
                    "Approved. The change is done, and it is listed under Activity."
                    if result == "approved"
                    else "The database rejected this change, so nothing was changed. See the note under Activity."
                )
            elif form.get("decision") == "decline":
                execute.decline(s["conninfo"], policy, str(request_id), note)
                s["message"] = "Declined. Nothing was changed."
        except (execute.Changed, PolicyError) as e:
            s["message"] = str(e)
        return RedirectResponse("/", 303)

    return Starlette(
        routes=[
            Route("/", home),
            Route("/login", sign_in, methods=["POST"]),
            Route("/logout", sign_out, methods=["POST"]),
            Route("/requests/{id:uuid}", decide, methods=["POST"]),
            Route("/requests/{id:uuid}/undo", undo, methods=["POST"]),
            Route("/activity", show_activity),
        ],
        # Blocks other websites from reaching this page through DNS tricks.
        middleware=[Middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost"])],
    )


def _csrf(token: str) -> str:
    return f'<input type="hidden" name="csrf" value="{token}">'


def _request(conn, policy: Policy, r: dict, csrf: str) -> str:
    op, name = r["operation"], escape(r["table_name"])
    try:
        with conn.transaction():  # one bad request must not break the page for the others
            plan = execute.preview(conn, policy, r)
            no_undo = execute.undo_blocker(conn, policy.table(r["table_name"]), r)
        n = len(plan["before"]) or 1
        title = f"{op.capitalize()} {n} row{'s' if n != 1 else ''} {'into' if op == 'insert' else 'in' if op == 'update' else 'from'} {name}"
        body = "".join(f'<p class="alert">{escape(w)}</p>' for w in plan["warnings"]) + _table(op, plan)
        if no_undo:
            body += f'<p class="alert">You will not be able to undo this. {escape(no_undo)}</p>'
        style = "danger" if op == "delete" else "yes"
        approve = f'<button class="{style}" name="decision" value="approve">Approve {op}</button>'
        fingerprint = f'<input type="hidden" name="fingerprint" value="{plan["fingerprint"]}">'
    except (PolicyError, psycopg.Error) as e:
        why = str(e) if isinstance(e, PolicyError) else "The database could not read these rows."
        title, body = f"{op.capitalize()} on {name}", f'<p class="alert">This cannot be approved. {escape(why)}</p>'
        approve = fingerprint = ""
    return f"""<section data-request="{r["id"]}"><h2>{title}</h2>
    <p>The agent's reason: “{_cell(r["reason"])}”</p>{body}
    <form method="post" action="/requests/{r["id"]}">{_csrf(csrf)}{fingerprint}
    <label>Note to the agent (optional)<input name="note" maxlength="500"></label>
    {approve} <button name="decision" value="decline">Decline</button></form></section>"""


def _table(op: str, plan: dict) -> str:
    changes = plan["changes"]
    if op == "insert":
        head, rows = list(changes), "<tr>" + "".join(f"<td><ins>{_cell(v)}</ins></td>" for v in changes.values()) + "</tr>"
    else:
        head = list(plan["before"][0])
        rows = "".join(
            f'<tr{" class=gone" if op == "delete" else ""}>'
            + "".join(
                f"<td><del>{_cell(v)}</del> → <ins>{_cell(changes[c])}</ins></td>" if c in changes else f"<td>{_cell(v)}</td>"
                for c, v in row.items()
            )
            + "</tr>"
            for row in plan["before"]
        )
    return f'<div class="scroll"><table><tr>{"".join(f"<th>{escape(c)}" for c in head)}</tr>{rows}</table></div>'
