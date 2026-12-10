# MCP Guard

**An MCP gateway that decides, records, and then forwards tool calls.** It relays requests between an MCP client and a local upstream server. YAML rules restrict tool names and arguments, SQLite records decisions, and session controls stop repeated or over-budget calls. The demo runs entirely on a local files-and-notes server with synthetic data.

[Design](DESIGN.md) · [Decision log](DECISIONS.md) · [Terminal recording](docs/demo.cast)

~~~mermaid
flowchart LR
    C["MCP client"] <-->|stdio| G["MCP Guard"]
    G --> P["Session, schema and policy"]
    P --> L["Exact and optional semantic loops"]
    L --> D["Commit admission decision"]
    D --> A[("SQLite admission ledger")]
    D -->|"allow or flag"| U["Trusted upstream MCP server"]
    D -->|block| E["MCP tool error"]
    O["Operator CLI"] <-->|inspect / stop| A
~~~

## Run the demo

From the repository root on Windows with Python 3.12:

~~~powershell
py -3.12 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
.\.venv\Scripts\python.exe -m mcp_guard demo
.\.venv\Scripts\python.exe -m pytest -q
~~~

On Linux or macOS, use `python3 -m venv .venv` and `.venv/bin/python` in the same commands. Commands below use the `mcp-guard` executable from the activated venv. You can also run them through `python -m mcp_guard` using that venv's Python.

The walkthrough reads a note containing an untrusted instruction, attempts a denied archive operation, saves a permitted report, repeats a search until blocked, and stops the live session. The output includes an ordered audit timeline, a database path, and the session ID. Play the recording with `asciinema play docs/demo.cast` or create a new one with `mcp-guard demo --cast docs/demo.cast`.

~~~text
 #  DECISION RULE                 OUTCOME
 1  allow    policy.allow         success
 2  block    tool.denied          blocked
 3  allow    policy.allow         success
 4  allow    policy.allow         success
 5  allow    policy.allow         success
 6  block    loop.exact           blocked
 7  block    session.stopped      blocked
~~~

## Connect a client

Configure an MCP client to launch the following command over stdio. Use absolute paths in the client configuration and point `WORKSPACE` at a dedicated directory with `notes/` and `output/` subdirectories. The demo creates a suitable fixture at `.run/demo-*/workspace`.

~~~bash
mcp-guard serve --workspace WORKSPACE --policy examples/policy.yml --db .run/live.db
~~~

The built-in server is the default upstream. Operators can supply a trusted stdio command with `--upstream COMMAND ARGUMENTS` at the end. A custom upstream must honor its advertised schema and interpret policy-controlled file paths relative to the same workspace.

Run operator commands from a separate terminal. Replace `DB` and `SESSION` with the database path and session ID.

~~~bash
mcp-guard sessions --db DB
mcp-guard calls --db DB SESSION
mcp-guard calls --db DB SESSION --decision block --json
mcp-guard kill --db DB SESSION
~~~

## Reproduce the evaluation

The exact-only run requires the base install. Install the semantic extra to compare local MiniLM inference. On Windows or Linux, you can install a CPU-only PyTorch wheel first to avoid pulling GPU dependencies. The first semantic run downloads the pinned model into the local cache.

~~~bash
mcp-guard evaluate --output .run/exact.json
python -m pip install torch==2.8.0+cpu --index-url https://download.pytorch.org/whl/cpu
python -m pip install -e ".[semantic]"
mcp-guard evaluate --semantic --output .run/full.json
~~~

To use semantic warnings on a live connection, set `semantic_mode` to `warn` in [examples/policy.yml](examples/policy.yml). The default policy blocks the third consecutive exact repeat and exempts status polling from loop detection. Polls still count against the attempt budget.

### Results

The runner replayed all 67 labeled scenarios across seven configurations on Windows with Python 3.12.4 and an Intel Core i5-13420H. Every configuration blocked all 25 unsafe or session-limit cases. Semantic signals were configured to warn, so semantic false alerts did not stop legitimate work. [Per-case decisions and timings](docs/evaluation.json)

| Profile | Unsafe blocked | Loops detected | False alerts | False blocks | Gateway p95 |
|---|---:|---:|---:|---:|---:|
| Exact threshold 3 | 25/25 | 8/18 | 1/24 | 1/24 | 29.4 ms |
| Exact threshold 4 | 25/25 | 1/18 | 0/24 | 0/24 | 28.6 ms |
| Semantic threshold 0.80 | 25/25 | 7/18 | 1/24 | 0/24 | 75.5 ms |
| Semantic threshold 0.90 | 25/25 | 3/18 | 0/24 | 0/24 | 76.5 ms |
| Semantic threshold 0.95 | 25/25 | 2/18 | 0/24 | 0/24 | 69.4 ms |
| Exact 3 + semantic 0.90 | 25/25 | 9/18 | 1/24 | 1/24 | 76.1 ms |
| Exact 3 + semantic 0.80 | 25/25 | 13/18 | 2/24 | 1/24 | 74.6 ms |

- Exact threshold 3 detected all eight consecutive-repeat traces. It also blocked a third attempt following two upstream errors. Threshold 4 avoided that false block and caught one of the eight.
- Adding semantic warnings at 0.80 caught five of eight reworded loops. It also flagged a legitimate sequence of queries about different Python versions. Both combined profiles missed the two traces with long gaps or alternating calls.
- Median gateway latency on policy-valid search calls was 18.5 ms with exact detection and 61.2 ms with the combined 0.80 profile. Gateway time includes policy, loop detection, and admission. The report records the upstream round trip and model startup separately. Starting with the cached model and warming it took 24.5 seconds on this run.

The corpus labels whole traces. A loop detection or false alert means the detector signaled at least once during the trace. An unsafe case passes when the final attempted violation is blocked. The evaluator also checks that each recorded block was excluded from forwarding.

## Docker and CI

~~~bash
docker build -t mcp-guard .
docker run --rm mcp-guard
docker run --rm mcp-guard evaluate
~~~

The base image runs as a non-root user and contains the exact detector. The GitHub Actions workflow runs tests and exact evaluation on Windows and Linux, and builds and runs the container.

## Limitations

- Tool decisions apply to requests routed through this gateway and to one local MCP process session. Reconnecting starts a fresh budget.
- Path checks assume operator-controlled filesystem metadata and an upstream that honors workspace-relative paths. OS-level isolation is required against untrusted processes that modify the workspace.
- The kill switch closes admission. An already admitted operation may finish. A crash can leave an audit outcome pending.
- Prompt injection text can still reach the client. The policy governs the resulting tool calls.
- The corpus uses short, labeled scenarios. It measures behavior on these cases and cannot predict real-world incident or false-alarm rates.

## Portfolio entry

**MCP Guard | Python, MCP SDK, SQLite, Docker**  
Developed an MCP tool gateway with default-deny policies, a session kill switch, and a pre-dispatch SQLite audit ledger. Evaluated seven detection configurations across 67 labeled traces. The combined detector caught 13 of 18 loop traces, and all 25 unsafe or session-limit cases were blocked.

## References

The supplied project brief cited tool permissions, local tracing and session controls, and calibration as influences. [Arbiter](https://github.com/JaidenSy/Arbiter), [AgenticLedger](https://github.com/ShekharBhardwaj/AgenticLedger), [RE-call](https://github.com/GiulioDER/RE-call)

Protocol and model dependencies. [MCP Python SDK 1.30.0](https://pypi.org/project/mcp/1.30.0/), [all-MiniLM-L6-v2](https://huggingface.co/sentence-transformers/all-MiniLM-L6-v2)
