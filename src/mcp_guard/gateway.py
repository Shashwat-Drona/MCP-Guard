"""Admission pipeline independent of the MCP transport."""

import asyncio
import logging
import sqlite3
from time import perf_counter

from jsonschema import Draft202012Validator
from mcp.types import CallToolResult, TextContent
from referencing import Registry
from referencing.exceptions import Unresolvable

from .audit import utc_now
from .loops import LoopDetector
from .policy import Rejected, normalize


log = logging.getLogger(__name__)


def elapsed(start):
    return (perf_counter() - start) * 1000


def error_result(rule, reason):
    return CallToolResult(
        isError=True,
        content=[TextContent(type="text", text=f"MCP Guard [{rule}] {reason}")],
        structuredContent={"rule": rule, "reason": reason},
    )


class Gateway:
    def __init__(self, workspace, policy, audit, tools, forward, embed=None):
        self.workspace = workspace.resolve(strict=True)
        self.policy = policy
        self.audit = audit
        self.tools = [tool for tool in tools if tool.name in policy.tools and policy.tools[tool.name].allow]
        self.validators = {}
        for tool in self.tools:
            Draft202012Validator.check_schema(tool.inputSchema)
            self.validators[tool.name] = Draft202012Validator(tool.inputSchema, registry=Registry())
        self.forward = forward
        self.loops = LoopDetector(policy.loops, embed)
        self.lock = asyncio.Lock()
        self.session = audit.start()

    def check_policy(self, tool, args):
        if tool not in self.validators:
            raise Rejected("tool.denied", "Tool is not allowed by policy and upstream discovery")
        try:
            valid = self.validators[tool].is_valid(args)
        except Unresolvable as exc:
            raise Rejected("arguments.schema", "Tool schema has an unresolved reference") from exc
        if not valid:
            raise Rejected("arguments.schema", "Arguments violate the tool schema")
        return normalize(self.workspace, self.policy.tools[tool], args)

    async def call(self, tool, args):
        started, timestamp = perf_counter(), utc_now()
        # Intentionally record argument shape only. Values can contain credentials,
        # private queries or file content. Unknown keys can themselves be secrets.
        validator = self.validators.get(tool)
        expected = validator.schema.get("properties", {}) if validator else {}
        safe_args = {"count": len(args), "known_keys": sorted(args.keys() & expected.keys())}
        async with self.lock:
            try:
                admission = await self.admit(tool, args, safe_args, started, timestamp)
            except sqlite3.Error:
                log.error("Audit admission unavailable")
                return error_result("audit.unavailable", "Call could not be admitted")
        return await self.dispatch(admission, tool, started)

    async def admit(self, tool, args, safe_args, started, timestamp):
        budget = self.policy.max_calls
        decision, rule, reason = "allow", "policy.allow", "Policy checks passed"
        signal = attempt = normalized = None
        try:
            restriction = self.audit.restriction(self.session, budget)
            if restriction:
                raise Rejected(*restriction)
            normalized = self.check_policy(tool, args)
            attempt, signal = await self.loops.observe(tool, normalized, self.policy.tools[tool])
            if signal:
                decision = "flag" if signal.mode == "warn" else "block"
                rule, reason = f"loop.{signal.detector}", "Repeated tool activity detected"
        except Rejected as exc:
            decision, rule, reason = "block", exc.rule, str(exc)
        except (OSError, ValueError, RuntimeError, TypeError):
            log.error("Unable to evaluate tool input or repetition state")
            decision, rule, reason = "block", "guard.evaluation", "Call could not be evaluated"

        row = self.audit.admit(
            self.session, budget, timestamp, tool, safe_args, decision, rule, reason, signal, elapsed(started)
        )
        if attempt is not None and row[2] not in {"session.stopped", "session.budget"}:
            self.loops.history.append(attempt)
        return row, attempt, normalized

    async def dispatch(self, admission, tool, started):
        (call_id, decision, rule, reason), attempt, normalized = admission
        gateway_ms = elapsed(started)
        if decision == "block":
            self.finish(call_id, gateway_ms, None, "blocked")
            return error_result(rule, reason)

        upstream_start = perf_counter()
        outcome = "interrupted"
        try:
            result = await self.forward(tool, normalized)
            outcome = "tool_error" if result.isError else "success"
            attempt.failed = bool(result.isError)
            return result
        except Exception:
            log.warning("Upstream request failed")
            attempt.failed = True
            outcome = "transport_error"
            return error_result("upstream.failure", "Upstream request failed")
        finally:
            self.finish(call_id, gateway_ms, elapsed(upstream_start), outcome)

    def finish(self, call_id, gateway_ms, upstream_ms, outcome):
        try:
            self.audit.finish(call_id, gateway_ms, upstream_ms, outcome)
        except sqlite3.Error:
            log.error("Could not finalize audit call %s", call_id)

    def close(self):
        self.audit.close(self.session)
