"""Human-readable Markdown rendering of an IntelReport."""

from __future__ import annotations

from intelhunt.agents.threat_intel import IntelReport


def to_markdown(report: IntelReport) -> str:
    lines = [
        f"# Hunting package: {report.title}",
        "",
        (
            f"_Generated {report.generated_at} by {report.agent} v{report.agent_version}. "
            f"Autonomy level {report.autonomy_level}. Requires analyst review._"
        ),
        "",
        "## Hypothesis",
        "",
        report.hypothesis.statement,
        "",
        "## ATT&CK techniques",
        "",
        "| Technique | Name | Tactic | Evidence (line) |",
        "|-----------|------|--------|-----------------|",
    ]
    for t in report.techniques:
        ev = t.evidence[0]
        excerpt = ev.excerpt.replace("|", "\\|")[:90]
        lines.append(f"| {t.technique_id} | {t.name} | {t.tactic} | L{ev.line}: {excerpt} |")
    lines += ["", "## Indicators", "", "| Type | Value | First seen (line) |", "|------|-------|-------------------|"]
    for i in report.indicators:
        lines.append(f"| {i.type} | `{i.value}` | L{i.evidence[0].line} |")
    lines += ["", "## Log sources to check", ""]
    lines += [f"- {ls}" for ls in report.hypothesis.log_sources]
    lines += ["", "## Draft Sigma rule", "", "```yaml", report.hypothesis.sigma_rule.rstrip(), "```", ""]
    return "\n".join(lines)
