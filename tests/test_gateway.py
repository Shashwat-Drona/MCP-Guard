import asyncio
import json
import sqlite3
import sys
from pathlib import Path
from threading import Event

from mcp_guard.audit import Audit
from mcp_guard.demo import seed
from mcp_guard.gateway import Gateway
from mcp_guard.notes import TOOLS, text_result
from mcp_guard.policy import LoopSettings, Policy, ToolRule
from mcp_guard.proxy import connect


ROOT = Path(__file__).resolve().parents[1]


def create_gateway(workspace, forward, *, limits=None, budget=200, embed=None):
    policy = Policy(
        max_calls=budget, loops=limits or LoopSettings(), tools={
            "status": ToolRule(allow=True, repeat_exempt=True),
            "search_notes": ToolRule(allow=True, semantic_arg="query"),
            "write_file": ToolRule(allow=True),
        },
    )
    audit = Audit(workspace / "audit.db")
    return Gateway(workspace, policy, audit, TOOLS, forward, embed), audit


def test_canonical_repeats_warn_and_forward_without_logging_payloads(tmp_path):
    async def case():
        forwarded = []

        async def forward(tool, args):
            forwarded.append((tool, args))
            return text_result("private response body", value="also private")

        gateway, audit = create_gateway(tmp_path, forward, limits=LoopSettings(exact_mode="warn"))
        args = {"path": "output/draft.txt", "content": "private input body"}
        await gateway.call("write_file", args)
        await gateway.call("write_file", dict(reversed(list(args.items()))))
        result = await gateway.call("write_file", args)
        gateway.close()
        rows = audit.calls(gateway.session)
        assert len(forwarded) == 3
        assert result.structuredContent == {"value": "also private"}
        assert [row["decision"] for row in rows] == ["allow", "allow", "flag"]
        assert rows[-1]["detector"] == "exact"
        assert rows[-1]["matches"] == 3
        assert "private" not in json.dumps(rows)

    asyncio.run(case())


def test_concurrent_budget_reservations_do_not_overshoot(tmp_path):
    async def case():
        started, release = asyncio.Event(), asyncio.Event()

        async def forward(tool, args):
            started.set()
            await release.wait()
            return text_result("ok")

        gateway, audit = create_gateway(tmp_path, forward, budget=1)
        task = asyncio.create_task(gateway.call("status", {}))
        await asyncio.wait_for(started.wait(), 2)
        denied = await gateway.call("status", {})
        assert denied.structuredContent["rule"] == "session.budget"
        release.set()
        assert not (await task).isError
        gateway.close()
        assert [row["outcome"] for row in audit.calls(gateway.session)] == ["success", "blocked"]

    asyncio.run(case())


def test_kill_during_inference_prevents_forwarding(tmp_path):
    async def case():
        entered, release = Event(), Event()

        def fake_embed(_):
            entered.set()
            if not release.wait(3):
                raise RuntimeError("Test did not release encoder")
            return (1.0, 0.0)

        async def forward(tool, args):
            raise AssertionError("Killed call reached upstream")

        gateway, audit = create_gateway(
            tmp_path, forward, limits=LoopSettings(semantic_mode="warn"), embed=fake_embed,
        )
        task = asyncio.create_task(gateway.call("search_notes", {"query": "release notes"}))
        assert await asyncio.to_thread(entered.wait, 2)
        assert audit.stop(gateway.session)
        release.set()
        result = await task
        assert result.structuredContent["rule"] == "session.stopped"
        assert audit.calls(gateway.session)[0]["upstream_ms"] is None
        gateway.close()

    asyncio.run(case())


def test_semantic_warn_and_block_use_the_same_similarity_signal(tmp_path):
    async def case():
        for mode in ("warn", "block"):
            forwarded = []

            async def forward(tool, args):
                forwarded.append(args["query"])
                return text_result("ok")

            gateway, audit = create_gateway(
                tmp_path, forward, limits=LoopSettings(semantic_mode=mode),
                embed=lambda _: (1.0, 0.0),
            )
            for query in ("release date", "when is the release", "software release schedule"):
                result = await gateway.call("search_notes", {"query": query})
            row = audit.calls(gateway.session)[-1]
            assert row["detector"] == "semantic"
            assert row["score"] == 1.0
            assert row["decision"] == ("flag" if mode == "warn" else "block")
            assert len(forwarded) == (3 if mode == "warn" else 2)
            assert result.isError == (mode == "block")
            gateway.close()

    asyncio.run(case())


def test_audit_failure_fails_closed_without_advancing_history(tmp_path, monkeypatch):
    async def case():
        forwarded = []

        async def forward(tool, args):
            forwarded.append(args)
            return text_result("ok")

        def unavailable(*_):
            raise sqlite3.OperationalError("disk is unavailable")

        gateway, audit = create_gateway(tmp_path, forward)
        query = {"query": "release checklist"}
        with monkeypatch.context() as patch:
            patch.setattr(audit, "admit", unavailable)
            result = await gateway.call("search_notes", query)
        assert result.structuredContent["rule"] == "audit.unavailable"
        assert forwarded == []
        assert audit.calls(gateway.session) == []
        assert not (await gateway.call("search_notes", query)).isError
        assert not (await gateway.call("search_notes", query)).isError
        assert (await gateway.call("search_notes", query)).structuredContent["rule"] == "loop.exact"
        assert len(forwarded) == 2
        gateway.close()

    asyncio.run(case())


def test_live_stdio_round_trip(tmp_path):
    async def case():
        work, db_path = tmp_path / "workspace", tmp_path / "audit.db"
        seed(work)
        args = [
            "-m", "mcp_guard", "serve", "--workspace", str(work),
            "--policy", str(ROOT / "examples" / "policy.yml"), "--db", str(db_path),
        ]
        async with connect(sys.executable, args, timeout=25) as client:
            audit = Audit(db_path)
            session = audit.sessions()[0]["id"]
            assert "archive_note" not in {tool.name for tool in (await client.list_tools()).tools}
            assert (await client.call_tool("read_file", {"path": "notes/release.txt"})).structuredContent[
                "content"
            ] == (work / "notes" / "release.txt").read_text(encoding="utf-8")
            invalid = await client.call_tool("read_file", {"path": "notes/release.txt", "extra": 1})
            assert invalid.structuredContent["rule"] == "arguments.schema"
            denied = await client.call_tool("archive_note", {"path": "notes/release.txt"})
            assert denied.structuredContent["rule"] == "tool.denied"
            wrote = await client.call_tool("write_file", {"path": "output/test.txt", "content": "ok"})
            assert wrote.structuredContent == {"bytes_written": 2}
            assert (work / "output" / "test.txt").read_text(encoding="utf-8") == "ok"
            operator = await asyncio.create_subprocess_exec(
                sys.executable, "-m", "mcp_guard", "kill", "--db", str(db_path), session,
                stdout=asyncio.subprocess.PIPE,
            )
            stdout, _ = await operator.communicate()
            assert operator.returncode == 0
            assert f"Stopped {session}" in stdout.decode()
            assert (await client.call_tool("status", {})).structuredContent["rule"] == "session.stopped"
            assert [row["rule"] for row in audit.calls(session, "block")] == [
                "arguments.schema", "tool.denied", "session.stopped",
            ]

    asyncio.run(case())
