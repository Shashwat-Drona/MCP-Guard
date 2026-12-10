# MCP Guard design

## Problem and trust boundary

An MCP client can invoke a tool after receiving an instruction from a user, a model, or content returned by another tool. MCP Guard controls what the client can request across one local stdio connection. Inbound arguments and returned content are untrusted. The workspace, policy, upstream command, and audit file belong to the operator. The upstream runs with the gateway user's OS privileges.

## Request lifecycle

1. Start an MCP client session to the upstream and read paginated tool definitions. Advertise the intersection of upstream tools and the YAML allowlist.
2. Take the per-session admission lock. Check the operator stop and per-session attempt budget before evaluating arguments.
3. Validate arguments against their JSON Schema. Apply file boundaries and UTF-8 content limits. Forward canonical workspace-relative paths.
4. Check for consecutive exact repeats, followed by semantic similarity when enabled. Warn mode forwards the call and records a flag. Block mode returns an error. Status polling has a repeat exemption and still counts against the budget.
5. Recheck stop and budget state in a SQLite write transaction. Increment the sequence and record the decision in the same transaction. Commit before sending the request upstream.
6. Return the upstream MCP result object for a forwarded call. A blocked call returns an MCP tool error with a stable rule. Update the same audit row with the outcome and timing.

The proxy disables the SDK's automatic input validation on its incoming handler so the gateway can audit schema violations. The gateway explicitly validates the argument object before forwarding. Malformed JSON-RPC messages are handled by the SDK before the call handler runs.

## Policy and paths

The example permits reads below notes/, writes below output/ up to 4,096 UTF-8 bytes, note search, and status polling. Unknown and explicitly denied tools receive the same denial code. Strict YAML validation runs at startup. The gateway's schema validator resolves local references only.

The file path contract accepts forward-slash-separated workspace-relative components. It rejects encoded forms, parent segments, Windows drive and alternate stream forms, device names, and trailing dots or spaces. Python resolves links and junctions before testing containment against the workspace and tool root. Sensitive filename rules match both the supplied spelling and the resolved path. The upstream rechecks its own roots immediately before filesystem access and stages writes beside their destination before replacement.

Path validation assumes trusted local processes control workspace metadata. Another process with write access can change links between validation and use. Hard links and upstreams with different path semantics also require an OS-level boundary.

## Admission and durability

The audit transaction is the admission point. A stop committed first wins, including when it arrives during inference. An admitted request can complete after a stop. The CLI can operate from another process against the same database. WAL lets readers inspect the timeline while a writer records events. SQLite serializes competing writes.

Each audit row contains arrival time, session, sequence, tool, argument count and known keys, decision, reason, loop detector, similarity score, match count, gateway time, upstream time, and outcome. Arguments and response bodies may contain sensitive payloads, so their values are omitted. The upstream outcome starts as pending. A crash may leave the pending state for reconciliation. Failure to record admission blocks forwarding. Failure to finalize an outcome does not retry the upstream side effect.

Budgets apply to a single MCP process session. A restart creates a new budget. A client able to invoke the upstream directly can bypass the gateway.

## Loop definitions

- **Exact.** Hash the tool name and canonical arguments. Count consecutive identical policy-valid attempts after their admission decisions are recorded, including attempts blocked by the detector. One identical retry after an upstream error bypasses the check.
- **Semantic.** Encode only the configured text argument with local MiniLM. Score against prior vectors for the same tool. Two qualifying matches in the previous five policy-valid attempts signal a repeat at the default threshold of 0.90. Unit vectors yield cosine similarity by dot product. Exact decisions take priority.
- **Complexity.** The size of the input and key sorting determine canonicalization cost. History is bounded by the larger of the exact threshold and semantic window. Inference dominates semantic computation. Comparing W vectors of dimension D takes O(W × D).

## Scope

MCP Guard targets one trusted upstream, static tool discovery, a local operator, and stdio tool calls. Prompt text remains visible to the client. Tool restrictions limit the effects of some instructions. Production isolation, authentication, cross-session budgets, tamper-evident logs, and distributed cancellation are outside this implementation.

## Sources

- [Official MCP Python SDK](https://github.com/modelcontextprotocol/python-sdk)
- [SQLite write-ahead logging](https://sqlite.org/wal.html)
- [Pinned MiniLM model revision](https://huggingface.co/sentence-transformers/all-MiniLM-L6-v2/commit/1110a243fdf4706b3f48f1d95db1a4f5529b4d41)
