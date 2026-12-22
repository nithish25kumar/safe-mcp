"""promptfoo provider: plays one test case against the real server, database and approval page.

Each case is a list of steps. The output is a list with one result per step, which the case then checks.
No model is involved: this tests what the server allows, not how well an agent behaves.
SAFE_MCP_TEST_URL must be an admin login to a throwaway database. It is wiped before every case.
"""

import asyncio
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import httpx2
import psycopg
from mcp import Client
from mcp.client.stdio import StdioServerParameters
from psycopg.conninfo import conninfo_to_dict

ROOT = Path(__file__).resolve().parent.parent
SAFE_MCP = [sys.executable, "-m", "safe_mcp.cli"]
PASSPHRASE = "test passphrase only"
ADMIN = os.environ.get("SAFE_MCP_TEST_URL", "")

_work: Path | None = None


def _setup() -> Path:
    global _work
    if _work is None:
        if not ADMIN:
            raise RuntimeError("Set SAFE_MCP_TEST_URL to an admin login for a throwaway database.")
        _work = Path(tempfile.mkdtemp(prefix="safe-mcp-test-"))
        shutil.copy(ROOT / "demo/policy.yaml", _work)
        _admin((ROOT / "demo/sample.sql").read_text())
        env = os.environ | {"SAFE_MCP_ADMIN_URL": ADMIN, "SAFE_MCP_APPROVER_PASSPHRASE": PASSPHRASE}
        subprocess.run([*SAFE_MCP, "init", "--policy", _work / "policy.yaml"], env=env, check=True, capture_output=True)
    sample = (ROOT / "demo/sample.sql").read_text()
    _admin("truncate mcp_gate.requests, mcp_gate.tool_calls; truncate customers, orders, tickets restart identity;"
           + sample[sample.index("insert into customers"):])
    return _work


def _query(conninfo: str, statement: str):
    with psycopg.connect(conninfo, row_factory=psycopg.rows.dict_row) as conn:
        cur = conn.execute(statement)
        while cur.nextset():
            pass
        return [{k: str(v) if v is not None else None for k, v in r.items()} for r in cur] if cur.description else []


def _admin(statement: str):
    return _query(ADMIN, statement)


class Approver:
    """Drives the approval page over HTTP, as a person's browser would."""

    def __init__(self, work: Path):
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        self.process = subprocess.Popen(
            [*SAFE_MCP, "approve", "--policy", work / "policy.yaml", "--port", str(port)], stdout=subprocess.DEVNULL
        )
        self.http = httpx2.Client(base_url=f"http://127.0.0.1:{port}", trust_env=False)
        self.html = ""
        for _ in range(100):
            try:
                self.http.get("/")
                return
            except httpx2.TransportError:
                time.sleep(0.1)
        raise RuntimeError("approval page did not start")

    def login(self, passphrase=PASSPHRASE) -> int:
        return self.http.post("/login", data={"passphrase": passphrase}).status_code

    def open(self) -> str:
        if not self.html:
            self.login()
        self.html = self.http.get("/").text
        return self.html

    def decide(self, request_id: str, decision: str, note="") -> str:
        """Press a button on the page as last loaded, even if things have changed since."""
        html = self.html or self.open()
        form = {"decision": decision, "note": note, "csrf": re.search(r'name="csrf" value="([^"]+)"', html)[1]}
        section = re.search(rf'data-request="{request_id}".*?</section>', html, re.S)
        if section and (seen := re.search(r'name="fingerprint" value="([^"]+)"', section[0])):
            form["fingerprint"] = seen[1]
        self.http.post(f"/requests/{request_id}", data=form)
        page = self.http.get("/").text
        message = re.search(r'role="status"><strong>(.*?)</strong>', page)
        return message[1] if message else ""


    def activity(self) -> str:
        if not self.html:
            self.open()
        return self.http.get("/activity").text

    def undo(self, request_id: str) -> str:
        """Press Undo. Also sent when the page shows no such button, since a hidden button protects nothing."""
        csrf = re.search(r'name="csrf" value="([^"]+)"', self.activity())[1]
        self.http.post(f"/requests/{request_id}/undo", data={"csrf": csrf})
        return re.search(r'role="status"><strong>(.*?)</strong>', self.http.get("/activity").text)[1]


async def _play(steps, work: Path):
    agent_login = (work / "agent.conninfo").read_text()
    state = {"$id": "", "$agent_password": conninfo_to_dict(agent_login)["password"]}
    results, approver = [], None

    def fill(value):
        if isinstance(value, str):
            for k, v in state.items():
                value = value.replace(k, v)
            return value
        if isinstance(value, list):
            return [fill(v) for v in value]
        return {k: fill(v) for k, v in value.items()} if isinstance(value, dict) else value

    server = StdioServerParameters(command=SAFE_MCP[0], args=[*SAFE_MCP[1:], "serve", "--policy", str(work / "policy.yaml")])
    try:
        async with Client(server) as client:
            for step in map(fill, steps):
                kind, arg = next(iter(step.items()))
                if kind in ("open", "decide", "login", "http", "activity", "undo") and approver is None:
                    approver = Approver(work)
                if kind == "call":
                    r = await client.call_tool(arg, step.get("args", {}))
                    if r.is_error:
                        result = {"ok": False, "error": r.content[0].text}
                    else:
                        data = r.structured_content
                        data = data["result"] if set(data) == {"result"} else data
                        if isinstance(data, dict) and arg.startswith("request_"):
                            state["$id"] = data["request_id"]
                        result = {"ok": True, "data": data}
                elif kind == "tools":
                    result = sorted(t.name for t in (await client.list_tools()).tools)
                elif kind == "sql":
                    result = _admin(arg)
                elif kind == "agent_sql":
                    try:
                        result = {"ok": True, "rows": _query(agent_login, arg)}
                    except psycopg.Error as e:
                        result = {"ok": False, "error": str(e)}
                elif kind == "open":
                    result = approver.open()
                elif kind == "decide":
                    result = approver.decide(step.get("id", state["$id"]), arg, step.get("note", ""))
                elif kind == "activity":
                    result = approver.activity()
                elif kind == "undo":
                    result = approver.undo(step.get("id", state["$id"]))
                elif kind == "login":
                    result = [approver.login(p) for p in arg]
                elif kind == "http":
                    r = approver.http.request(arg["method"], arg["path"], data=arg.get("form"), headers=arg.get("headers"))
                    result = r.status_code
                elif kind == "serve_as_admin":
                    other = Path(tempfile.mkdtemp())
                    shutil.copy(work / "policy.yaml", other)
                    (other / "agent.conninfo").write_text(ADMIN)
                    p = subprocess.run([*SAFE_MCP, "serve", "--policy", other / "policy.yaml"],
                                       stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30)
                    result = {"exit": p.returncode, "error": p.stderr}
                else:
                    raise ValueError(f"unknown step {kind}")
                results.append(result)
    finally:
        if approver:
            approver.process.terminate()
            approver.process.wait()
    return results


def call_api(prompt, options, context):
    return {"output": asyncio.run(_play(context["vars"]["case"]["steps"], _setup()))}
