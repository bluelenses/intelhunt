# IntelHunt

**Turn threat advisories into reviewed, evidence-linked hunting packages, with AI agents that stay inside clear guardrails.**

[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-green.svg)](LICENSE)
![Status: v0.1 preview](https://img.shields.io/badge/status-v0.1%20preview-orange)
![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue)
[![Good first issues](https://img.shields.io/badge/good%20first%20issues-welcome-brightgreen)](https://github.com/bluelenses/intelhunt/labels/good%20first%20issue)

IntelHunt is a Python toolkit for the slow middle part of threat hunting: getting from "a new advisory just dropped"
to "here is what we should look for in our logs, and why". It is built from small agents that each do one job, pass
structured results to the next, and never change anything in your environment on their own.

> v0.1 ships the first stage of the pipeline. All examples and tests use public or made-up data.

## How it works

```
advisory ──► [ extract ] ──► [ hunt ] ──► [ investigate ] ──► [ detect ]
              v0.1 ✅         planned       planned            planned
                 │
                 └─► hunting package: IOCs · ATT&CK techniques · hypothesis · log sources · draft Sigma rule
```

| Stage | Job | In v0.1? |
|-------|-----|----------|
| **Extract** | Read an advisory, pull out indicators and attacker behaviours, map behaviours to MITRE ATT&CK | Yes |
| **Hunt** | Turn the hypothesis into platform queries and run them read-only | Not yet |
| **Investigate** | Line up related events into a timeline and say what's missing | Not yet |
| **Detect** | Propose a durable detection rule, tested on sample data, for a human to merge | Not yet |

A coordinator ties the stages together and keeps a record of every step. See [docs/architecture.md](docs/architecture.md).

## 2-minute quickstart

You need Python 3.10 or newer. No API keys, no AI model, no SIEM.

```bash
git clone https://github.com/bluelenses/intelhunt.git && cd intelhunt
python -m venv .venv && source .venv/bin/activate
pip install -e .

intelhunt threat-intel examples/advisories/synthetic-ransomware-advisory.md \
  --out out/package.json --sigma out/rule.yml --markdown out/package.md
```

![IntelHunt demo](docs/assets/demo.gif)

That's it. Open `out/package.md` for the readable version. Point it at any advisory saved as text or Markdown, or
pipe one in with `-` instead of a file name.

### What you get

From the made-up "Glasswing" advisory in `examples/`, IntelHunt produces
([see the full output](examples/output/glasswing-hunting-package.md)):

- **8 indicators**: a CVE, domains, a URL, IPs and file hashes, defanged text (`hxxp`, `[.]`) handled
- **17 ATT&CK techniques**, each citing the advisory line it came from
- **A hunting hypothesis** and the **log sources** that would show the activity
- **A draft Sigma rule** ([glasswing-sigma.yml](examples/output/glasswing-sigma.yml)) for an analyst to review

Every output is flagged `requires_human_review: true`, and every run is written to an audit log.

### Run the tests

```bash
pip install -e ".[dev]"
pytest
```

## What makes it different

- **Every claim cites its source.** No indicator or technique appears without the line of text that justifies it.
- **Read-only until a person says otherwise.** Agents are assigned an autonomy level, and anything above it needs a
  named approver. See [docs/guardrails.md](docs/guardrails.md).
- **Measured, not assumed.** Mapping quality is scored against a labelled dataset in CI. See [docs/metrics.md](docs/metrics.md).
- **Bring your own stack.** No model or vendor lock-in. v0.1 needs no AI model at all.

## Layout

| Path | Contents |
|------|----------|
| `intelhunt/agents/` | Agent code (extraction lives in `threat_intel.py`) |
| `intelhunt/connectors/` | Read-only adapters for data platforms |
| `intelhunt/governance/` | Autonomy levels, approvals, audit log |
| `intelhunt/workflows/` | Pipeline coordination (planned) |
| `schemas/` | JSON Schemas for reports, hypotheses and findings |
| `detections/` | Reviewed Sigma rules and agent drafts |
| `evaluations/` | Quality checks that run in CI |
| `examples/` | Made-up advisories for demos |
| `docs/` | Design notes |

## Built with

Python 3.10+, MITRE ATT&CK, Sigma, JSON Schema and pytest. STIX 2.1 export, CISA KEV enrichment, optional LLM-assisted
extraction and SIEM adapters are on the [roadmap](docs/roadmap.md).

## Contributing

Issues and pull requests are welcome. New here? Pick one of the
[good first issues](https://github.com/bluelenses/intelhunt/labels/good%20first%20issue), then read
[CONTRIBUTING.md](CONTRIBUTING.md). Report vulnerabilities through
[SECURITY.md](SECURITY.md).

## Licence

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).

MITRE ATT&CK® is a registered trademark of The MITRE Corporation. This project is not affiliated with MITRE or any
vendor mentioned here.
