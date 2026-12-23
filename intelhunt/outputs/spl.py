"""Draft Splunk SPL searches from an IntelReport."""

from __future__ import annotations

from intelhunt.agents.threat_intel import TECHNIQUES, IntelReport


def _q(value: str) -> str:
    """Quote a value for SPL, escaping backslashes and double quotes."""
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def to_spl(report: IntelReport) -> str:
    """Return a draft SPL search. Network IOCs give a DNS search; otherwise command-line hints are used.

    The result is a starting point for an analyst: index and sourcetype names must be adapted.
    """
    domains = sorted({i.value for i in report.indicators if i.type == "domain"})
    ips = sorted({i.value for i in report.indicators if i.type == "ipv4"})
    searches: list[str] = []
    if domains:
        searches.append("index=* sourcetype=dns query IN (" + ", ".join(_q(d) for d in domains) + ")")
    if ips:
        searches.append("index=* (dest_ip IN (" + ", ".join(_q(i) for i in ips) + "))")
    if not searches:
        by_id = {t.technique_id: t for t in TECHNIQUES}
        hints: list[str] = []
        for tm in report.techniques:
            for h in by_id[tm.technique_id].sigma_hints:
                if h not in hints:
                    hints.append(h)
        hints = hints[:10] or ["REPLACE_WITH_BEHAVIOUR"]
        searches.append("index=* " + "(" + " OR ".join("CommandLine=" + _q("*" + h + "*") for h in hints) + ")")
    return "\n".join(searches) + "\n"
