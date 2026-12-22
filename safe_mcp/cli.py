import argparse
import getpass
import json
import logging
import os
import shutil
import sys
from pathlib import Path

import psycopg

from . import approve, db, policy as policies, server, setup

CONNINFO = "agent.conninfo"


def _passphrase() -> str:
    phrase = os.environ.get("SAFE_MCP_APPROVER_PASSPHRASE") or getpass.getpass(
        "Choose an approver passphrase, 12+ characters (hidden, not saved): "
    )
    if len(phrase) < 12:
        raise SystemExit("The passphrase needs at least 12 characters.")
    if "SAFE_MCP_APPROVER_PASSPHRASE" not in os.environ and getpass.getpass("Type it again: ") != phrase:
        raise SystemExit("The passphrases do not match.")
    return phrase


def _agent_conninfo(policy_path: Path) -> str:
    path = policy_path.parent / CONNINFO
    if not path.exists():
        raise SystemExit(f"{path} is missing. Run 'safe-mcp init' first.")
    return path.read_text().strip()


def main():
    parser = argparse.ArgumentParser(prog="safe-mcp")
    parser.add_argument("command", choices=["draft-policy", "init", "serve", "approve", "client-config"])
    parser.add_argument("--policy", type=Path, default=Path("policy.yaml"))
    parser.add_argument("--port", type=int, default=8765, help="port of the approval page")
    args = parser.parse_args()
    path = args.policy.resolve()
    # stdout belongs to the MCP protocol, so logs go to stderr.
    logging.basicConfig(level=logging.WARNING, stream=sys.stderr)
    try:
        {"draft-policy": _draft, "init": _init, "serve": _serve, "approve": _approve, "client-config": _client_config}[args.command](path, args)
    except psycopg.OperationalError as e:
        raise SystemExit(f"Could not connect to the database: {e}") from None
    except policies.PolicyError as e:
        raise SystemExit(str(e)) from None


def _draft(path, args):
    if path.exists():
        raise SystemExit(f"{path} already exists. Move it away first.")
    text, left_out = setup.draft_policy(db.ask_admin())
    path.write_text(text)
    print(f"Wrote {path}. Review it, then run 'safe-mcp init'.")
    if left_out:
        print("Left out because they look sensitive: " + ", ".join(left_out))


def _init(path, args):
    policy = policies.load(path)
    conninfo = setup.apply(db.ask_admin(), policy, _passphrase())
    out = path.parent / CONNINFO
    out.touch(mode=0o600)
    out.chmod(0o600)
    out.write_text(conninfo)
    print(f"Ready. The agent's read-only login is in {out}.\nStart the approval page with 'safe-mcp approve'.")


def _serve(path, args):
    policy, conninfo = policies.load(path), _agent_conninfo(path)
    with db.connect(conninfo) as conn:
        role = conn.execute("select current_user as role").fetchone()["role"]
        problems = db.privilege_problems(conn, policy, role)
    if problems:
        raise SystemExit("Refusing to start, because the agent's login does not match the policy. Run 'safe-mcp init' again.\n- " + "\n- ".join(problems))
    server.build(conninfo, policy).run()


def _approve(path, args):
    import uvicorn

    policy, conninfo = policies.load(path), _agent_conninfo(path)
    if db.accepts_any_password(conninfo, db.APPROVER):
        raise SystemExit("Refusing to start: this database accepts any password. Change 'trust' to 'scram-sha-256' in pg_hba.conf.")
    print(f"Approval page: http://127.0.0.1:{args.port}  (Ctrl+C to stop)")
    uvicorn.run(approve.build(conninfo, policy), host="127.0.0.1", port=args.port, log_level="warning")


def _client_config(path, args):
    """The settings to paste into Claude Desktop or Cursor, with this computer's full paths filled in."""
    folder = str(Path(__file__).resolve().parent.parent)
    command = ["run", "--directory", folder, "safe-mcp", "serve", "--policy", str(path)]
    print(json.dumps({"mcpServers": {"safe-mcp": {"command": shutil.which("uv") or "uv", "args": command}}}, indent=2))


if __name__ == "__main__":
    main()
