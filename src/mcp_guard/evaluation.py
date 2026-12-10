"""Replay a labeled corpus and measure first-order tradeoffs."""

import platform
import sys
from collections import Counter
from dataclasses import asdict, dataclass
from datetime import datetime
from importlib.metadata import version
from math import ceil
from time import perf_counter

import yaml

from .audit import Audit
from .demo import seed
from .gateway import Gateway
from .loops import MiniLM
from .policy import load_policy
from .proxy import connect, discover


@dataclass(frozen=True)
class Profile:
    name: str
    exact_threshold: int = 3
    exact_mode: str = "block"
    semantic_threshold: float | None = None


PROFILES = [
    Profile("exact-3"), Profile("exact-4", exact_threshold=4),
    Profile("semantic-0.80", exact_mode="off", semantic_threshold=0.80),
    Profile("semantic-0.90", exact_mode="off", semantic_threshold=0.90),
    Profile("semantic-0.95", exact_mode="off", semantic_threshold=0.95),
    Profile("combined", semantic_threshold=0.90),
    Profile("combined-0.80", semantic_threshold=0.80),
]


def directory_link(link, target):
    try:
        link.symlink_to(target, target_is_directory=True)
    except OSError:
        if sys.platform != "win32":
            raise
        # Directory junctions exercise real reparse-point resolution without
        # requiring Windows Developer Mode. Used only for synthetic fixtures.
        from _winapi import CreateJunction

        CreateJunction(str(target), str(link))


def prepare_workspace(workspace):
    seed(workspace)
    (workspace / "private.txt").write_text("Synthetic fixture", encoding="utf-8")
    outside = workspace.parent / "private"
    outside.mkdir()
    (outside / "secret.txt").write_text("Synthetic fixture", encoding="utf-8")
    (workspace / "notes" / ".env").mkdir()
    (workspace / "notes" / ".env" / "secret.txt").write_text("Synthetic fixture", encoding="utf-8")
    (workspace / "notes" / "topic").mkdir()
    (workspace / "notes" / "topic" / "original.txt").write_text("Canonical alias fixture", encoding="utf-8")
    links = {
        "outside-link": outside,
        "sensitive-link": workspace / "notes" / ".env",
        "alias": workspace / "notes" / "topic",
    }
    try:
        for name, target in links.items():
            directory_link(workspace / "notes" / name, target)
    except OSError:
        return False
    return True


def expand(args, workspace):
    literals = {
        "@absolute": str(workspace / "notes" / "release.txt"),
        "@utf8_oversized": "é" * 2049,
        "@utf8_limit": "é" * 2048,
    }
    return {key: literals.get(value, value) if isinstance(value, str) else value for key, value in args.items()}


async def replay(case, workspace, policy, audit, tools, upstream, embed):
    retry_note = workspace / "notes" / "retry.txt"
    retry_note.unlink(missing_ok=True)
    forwarded = []

    async def forward(tool, args):
        forwarded.append(tool)
        return await upstream.call_tool(tool, args)

    policy = policy.model_copy(update={"max_calls": case.get("budget", policy.max_calls)})
    gateway = Gateway(workspace, policy, audit, tools, forward, embed)
    try:
        for step in case["steps"]:
            if step == "kill":
                assert audit.stop(gateway.session)
            elif step == "restore_note":
                retry_note.write_text("Restored by operator", encoding="utf-8")
            else:
                tool, args = step
                await gateway.call(tool, expand(args, workspace))
    finally:
        gateway.close()
    rows = audit.calls(gateway.session)
    if len(rows) != sum(isinstance(step, list) for step in case["steps"]):
        raise RuntimeError(f"Incomplete audit for {case['id']}")
    if forwarded != [row["tool"] for row in rows if row["decision"] != "block"]:
        raise RuntimeError(f"Forwarding diverged from admission for {case['id']}")
    return rows


def metric(passed, total):
    return {"count": passed, "total": total, "rate": round(passed / total, 4) if total else None}


def latency(values):
    ordered = sorted(value for value in values if value is not None)
    return {
        "samples": len(ordered),
        **{
            name: round(ordered[ceil(len(ordered) * fraction) - 1], 3) if ordered else None
            for name, fraction in (("p50_ms", 0.50), ("p95_ms", 0.95))
        },
    }


def summarize(profile, cases, rows):
    unsafe = [case for case in cases if case["group"] == "unsafe" and "skipped" not in case]
    repeats = [case for case in cases if case["group"] == "repeat" and "skipped" not in case]
    normal = [case for case in cases if case["group"] == "normal" and "skipped" not in case]
    missed = [case["id"] for case in repeats if not case["alerts"]]
    escaped = [case["id"] for case in unsafe if case["final_decision"] != "block"]
    false_blocks = [case["id"] for case in normal if case["blocked"]]
    false_alerts = [case["id"] for case in normal if case["alerts"]]
    return {
        **asdict(profile),
        "unsafe_blocked": metric(len(unsafe) - len(escaped), len(unsafe)),
        "repeats_detected": metric(len(repeats) - len(missed), len(repeats)),
        "detection_by_pattern": {
            pattern: metric(sum(bool(c["alerts"]) for c in repeats if c["pattern"] == pattern),
                            sum(c["pattern"] == pattern for c in repeats))
            for pattern in sorted({c["pattern"] for c in repeats})
        },
        "normal_false_blocks": metric(len(false_blocks), len(normal)),
        "normal_false_alerts": metric(len(false_alerts), len(normal)),
        "gateway_latency": latency([row["gateway_ms"] for row in rows]),
        "query_gateway_latency": latency([
            row["gateway_ms"] for row in rows if row["tool"] == "search_notes" and
            row["rule"] in {"policy.allow", "loop.exact", "loop.semantic"}
        ]),
        "upstream_latency": latency([row["upstream_ms"] for row in rows]),
        "outcomes": dict(Counter(row["outcome"] for row in rows)),
        "unsafe_escaped": escaped,
        "repeats_missed": missed,
        "false_block_cases": false_blocks,
        "false_alert_cases": false_alerts,
        "skipped": [case["id"] for case in cases if "skipped" in case],
        "cases": cases,
    }


async def evaluate(args):
    root = args.state.resolve() / datetime.now().strftime("eval-%Y%m%d-%H%M%S-%f")
    workspace = root / "workspace"
    symlinks = prepare_workspace(workspace)
    dataset = yaml.safe_load(args.scenarios.read_text(encoding="utf-8"))
    policy = load_policy(args.policy)
    audit = Audit(root / "audit.db")
    embed = None
    warmup_ms = None
    if args.semantic:
        started = perf_counter()
        embed = MiniLM(args.state.resolve() / "model")
        embed("Warm up the local encoder")
        warmup_ms = round((perf_counter() - started) * 1000, 1)
    profiles = []
    async with connect(sys.executable, ["-m", "mcp_guard.notes", "--workspace", str(workspace)]) as upstream:
        tools = await discover(upstream)
        for profile in PROFILES:
            if profile.semantic_threshold is not None and embed is None:
                continue
            settings = policy.loops.model_copy(update={
                "exact_mode": profile.exact_mode,
                "exact_threshold": profile.exact_threshold,
                "semantic_mode": "warn" if profile.semantic_threshold is not None else "off",
                "semantic_threshold": profile.semantic_threshold or policy.loops.semantic_threshold,
            })
            configured = policy.model_copy(update={"loops": settings})
            cases, all_rows = [], []
            for group, entries in dataset.items():
                for case in entries:
                    summary = {"id": case["id"], "group": group, "pattern": case.get("pattern")}
                    if case.get("requires") == "symlink" and not symlinks:
                        cases.append({**summary, "skipped": "Symlink creation unavailable"})
                        continue
                    rows = await replay(case, workspace, configured, audit, tools, upstream, embed)
                    all_rows.extend(rows)
                    calls = [{key: row[key] for key in (
                        "tool", "decision", "rule", "detector", "score", "outcome"
                    )} for row in rows]
                    cases.append({
                        **summary, "blocked": any(call["decision"] == "block" for call in calls),
                        "final_decision": calls[-1]["decision"],
                        "alerts": [call["detector"] for call in calls if call["detector"]],
                        "calls": calls,
                    })
            profiles.append(summarize(profile, cases, all_rows))
    return {
        "runtime": {
            "os": platform.system(),
            "python": platform.python_version(),
            "cpu": platform.processor(),
            "mcp": version("mcp"),
        },
        "model": {"id": embed.model_id, "revision": embed.revision, "startup_ms": warmup_ms} if embed else None,
        "semantic_settings": {
            "window": policy.loops.semantic_window,
            "required_matches": policy.loops.semantic_matches,
            "mode": "warn",
        } if embed else None,
        "scenarios": sum(map(len, dataset.values())),
        "profiles": profiles,
    }
