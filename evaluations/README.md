# Evaluations

Evaluations measure agent quality and run in CI with the unit tests.

| Suite | Metric | Threshold |
|-------|--------|-----------|
| `test_technique_mapping.py` | ATT&CK technique mapping precision and recall on a labelled synthetic set | precision ≥ 0.8, recall ≥ 0.9 |

Planned (v0.4): hypothesis accuracy, query correctness, evidence traceability, false-positive rate, human
intervention and time saved. Contributions of labelled, **synthetic or public** datasets are very welcome.
