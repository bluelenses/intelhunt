# Metrics

| Metric | How it's measured | Status |
|--------|-------------------|--------|
| ATT&CK mapping precision / recall | Against `evaluations/datasets/technique_mapping.json` | In CI |
| Evidence coverage | Share of claims with a valid source reference (target 100%) | In unit tests |
| Hypothesis acceptance | Share of hypotheses an analyst keeps without major edits | Planned |
| Query success | Share of generated queries that run and return relevant events | Planned |
| Analyst rejections | Share of findings marked false positive | Planned |
| Time to first hunt | Minutes from advisory to a reviewed hypothesis, compared with doing it by hand | Planned |
