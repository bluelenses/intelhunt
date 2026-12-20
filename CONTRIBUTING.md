# Contributing to IntelHunt

Thanks for your interest! IntelHunt welcomes security engineers, detection engineers, threat intelligence analysts
and AI developers.

## Ways to contribute

- **Connectors** for SIEM, EDR and threat intelligence platforms (Sentinel, Splunk, Elastic, Falcon, Defender, TAXII).
- **New stages**, starting with the Hunt stage (see the [roadmap](docs/roadmap.md)).
- **ATT&CK mappings and Sigma hints** in `intelhunt/agents/attack_map.py`.
- **Evaluation datasets**: labelled, synthetic or public advisories and telemetry.
- **Documentation**, examples and bug reports.

## Ground rules

1. **Public or synthetic data only.** Never commit real customer data, internal logs, credentials, or confidential
   material belonging to any organisation.
2. **Evidence and review.** Agent outputs must keep evidence references and the `requires_human_review` flag.
3. **Governance stays on.** Changes that raise an agent's autonomy level need a design discussion in an issue first.
4. **Tests.** Add or update tests and evaluations for behaviour changes. `pytest` and `ruff check .` must pass.

## Development setup

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
pytest
ruff check .
```

## Pull requests

- Fork the repository and create a branch from `main`.
- Keep pull requests focused, and describe what changed and why.
- Sign off your commits (`git commit -s`) to certify the [Developer Certificate of Origin](https://developercertificate.org/).
- By contributing, you agree that your contributions are licensed under the Apache License 2.0.

## Code of conduct

This project follows the [Contributor Covenant](CODE_OF_CONDUCT.md).
