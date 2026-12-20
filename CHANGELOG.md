# Changelog

## v0.1.0 (2026-12-20)

First public preview.

- Extract stage: indicators (CVE, URL, domain, IPv4, MD5, SHA-1, SHA-256) with defang handling
- MITRE ATT&CK mapping from a starter set of 21 techniques, with a source citation for every match
- Hunting hypothesis, recommended log sources and a draft Sigma rule
- JSON, Markdown and Sigma outputs from the `intelhunt threat-intel` command
- Guardrails: autonomy levels, approval gate, append-only audit log
- JSON Schemas for reports, hypotheses, findings and evidence
- Technique-mapping evaluation in CI
