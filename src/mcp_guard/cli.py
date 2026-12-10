"""Local operator and developer entry points."""

import argparse
import asyncio
import json
from pathlib import Path

from .audit import Audit
from .demo import demo
from .proxy import serve


def main():
    parser = argparse.ArgumentParser(prog="mcp-guard")
    sub = parser.add_subparsers(dest="command", required=True)
    server = sub.add_parser("serve", help="serve a guarded MCP connection over stdio")
    server.add_argument("--workspace", type=Path, required=True)
    server.add_argument("--policy", type=Path, required=True)
    server.add_argument("--db", type=Path, required=True)
    server.add_argument("--model-cache", type=Path, default=Path(".run/model"))
    server.add_argument("--upstream", nargs=argparse.REMAINDER, help="trusted command and args (must come last)")

    for command in ("sessions", "calls", "kill"):
        operator = sub.add_parser(command)
        operator.add_argument("--db", type=Path, required=True)
        operator.add_argument("--json", action="store_true")
        if command != "sessions":
            operator.add_argument("session")
        if command == "calls":
            operator.add_argument("--decision", choices=["allow", "flag", "block"])

    walkthrough = sub.add_parser("demo", help="run a live walkthrough and print the audit timeline")
    walkthrough.add_argument("--state", type=Path, default=Path(".run"))
    walkthrough.add_argument("--policy", type=Path, default=Path("examples/policy.yml"))
    walkthrough.add_argument("--cast", type=Path, help="record an asciinema v2 terminal cast")

    evaluation = sub.add_parser("evaluate", help="replay labeled evaluation scenarios")
    evaluation.add_argument("--policy", type=Path, default=Path("examples/policy.yml"))
    evaluation.add_argument("--scenarios", type=Path, default=Path("scenarios/cases.yml"))
    evaluation.add_argument("--state", type=Path, default=Path(".run"))
    evaluation.add_argument("--semantic", action="store_true")
    evaluation.add_argument("--output", type=Path)

    args = parser.parse_args()
    if args.command == "serve":
        asyncio.run(serve(args.workspace, args.policy, args.db, args.model_cache, args.upstream))
        return
    if args.command == "demo":
        asyncio.run(demo(args.state, args.policy, args.cast))
        return
    if args.command == "evaluate":
        from .evaluation import evaluate

        report = asyncio.run(evaluate(args))
        output = json.dumps(report, indent=2) + "\n"
        if args.output:
            args.output.write_text(output, encoding="utf-8")
        for mode in report["profiles"]:
            print(json.dumps({key: value for key, value in mode.items() if key != "cases"}, indent=2))
        return

    if not args.db.is_file():
        parser.exit(1, f"Audit database does not exist: {args.db}\n")
    audit = Audit(args.db)
    if args.command == "kill":
        if not audit.stop(args.session):
            parser.exit(1, "No open session with that ID\n")
        print(json.dumps({"stopped": args.session}) if args.json else f"Stopped {args.session}")
        return
    if args.command == "sessions":
        rows = audit.sessions()
        if not args.json:
            for row in rows:
                state = "stopped" if row["stopped_at"] else "closed" if row["closed_at"] else "open"
                print(f"{row['id']}  {state:7}  {row['attempts']:>4} calls  {row['started_at']}")
            return
    else:
        rows = audit.calls(args.session, args.decision)
        if not args.json:
            for row in rows:
                score = f"  score={row['score']:.3f}" if row["score"] is not None else ""
                print(f"{row['sequence']:>4}  {row['decision']:5}  {json.dumps(row['tool']):18}  "
                      f"{row['rule']:20}  {row['outcome']:15}  {row['reason']}{score}")
            return
    print(json.dumps(rows, indent=2))
