"""Technique-mapping evaluation: precision/recall against a labelled synthetic dataset."""

import json
from pathlib import Path

from intelhunt.agents.threat_intel import map_techniques

DATASET = json.loads((Path(__file__).parent / "datasets/technique_mapping.json").read_text())


def test_technique_mapping_precision_recall():
    tp = fp = fn = 0
    for case in DATASET:
        predicted = {t.technique_id for t in map_techniques(case["text"])}
        expected = set(case["expected"])
        tp += len(predicted & expected)
        fp += len(predicted - expected)
        fn += len(expected - predicted)
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    print(f"precision={precision:.2f} recall={recall:.2f}")
    assert precision >= 0.8
    assert recall >= 0.9
