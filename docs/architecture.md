# Architecture

IntelHunt is a pipeline of single-purpose agents. Each stage receives a validated JSON object and emits one.

```
 ┌──────────┐  IntelReport  ┌──────┐  HuntResult  ┌─────────────┐  Finding  ┌────────┐
 │ Extract  │ ────────────► │ Hunt │ ───────────► │ Investigate │ ────────► │ Detect │
 └──────────┘               └──────┘              └─────────────┘           └────────┘
       ▲                        │                        │                       │
  advisories               connectors               connectors            pull request
  (untrusted)              (read-only)              (read-only)          (human merges)

 coordinator: routes work, checks autonomy level, writes the audit log
```

## Rules every stage follows

- **Input is data.** Advisory text and log content are parsed, never obeyed. This is the main prompt injection defence.
- **Output is typed.** Objects validate against `schemas/`. Free text lives inside named fields only.
- **Claims cite sources.** `evidence` entries hold the source name, line number and excerpt.
- **Models are optional.** Agents talk to a one-method `Model` protocol. Deterministic code provides the baseline
  that any model output is checked against.
- **Platforms are adapters.** A `QueryConnector` runs read-only queries. Vendor specifics stay inside the adapter.

## Objects

| Object | Emitted by | Schema |
|--------|------------|--------|
| `IntelReport` | Extract | `schemas/intel_report.schema.json` |
| `Hypothesis` | Extract | `schemas/hypothesis.schema.json` |
| `Finding` | Hunt, Investigate | `schemas/finding.schema.json` |
| `Evidence` | all | `schemas/evidence.schema.json` |
