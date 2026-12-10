# Design decisions

| Decision | Reason | Tradeoff |
|---|---|---|
| Stdio with one trusted upstream | Uses the same SDK on both sides and runs locally | HTTP routing and service identity need additional design |
| Filter discovery and enforce each call | Callers can send arbitrary tool names | Tool discovery is refreshed by restarting the gateway |
| Strict YAML and default deny | New tools receive no permissions by omission | Policy changes require restart |
| Canonical relative paths with one syntax | Containment depends on resolved path components | Some otherwise valid filenames are rejected |
| Separate read and write roots | Keeps generated output outside the notes corpus | A workflow that reads output needs a separately scoped tool |
| Record admission before forwarding | Retains evidence when an upstream request is interrupted | Durable writes add latency and a database failure stops admission |
| Mark the upstream outcome pending | Preserves uncertainty after a crash | Operators may need to reconcile with upstream state |
| Store argument shape and result status | Keeps payloads out of the audit viewer | Value-level debug needs a trusted reproduction |
| Serialize admission within a session | Keeps history and budget decisions consistent | Inference can delay other calls in the session |
| Count blocked attempts | Limits requests that never reach the upstream | Invalid requests can exhaust the client's own budget |
| Allow one identical retry after an error | Handles a common transient failure | Repeated transient errors can still cause a false block |
| Make the semantic model optional | Base install has no model dependency | The semantic benchmark requires CPU inference libraries |
| Score handwritten traces and list misses | Makes threshold tradeoffs inspectable | A small corpus gives no production guarantee |
