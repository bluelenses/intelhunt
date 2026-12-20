"""Threat Intelligence agent.

Reads a threat advisory (plain text or Markdown) and produces a structured
IntelReport: indicators of compromise, MITRE ATT&CK techniques with supporting
evidence, a testable hunting hypothesis, recommended log sources and a draft
Sigma rule.

This first version is deterministic and rule-based so it runs anywhere with no
AI model. An optional ``Model`` can be supplied later to refine the output; the
rule-based result stays as the evidence-backed baseline.
"""

from __future__ import annotations

import hashlib
import ipaddress
import re
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from typing import Protocol

from intelhunt.agents.attack_map import TECHNIQUES, Technique

AGENT_NAME = "threat-intel"
AGENT_VERSION = "0.1.0"


# ---------------------------------------------------------------------------
# Data model
# ---------------------------------------------------------------------------


@dataclass
class Evidence:
    source: str
    line: int
    excerpt: str


@dataclass
class Indicator:
    type: str
    value: str
    evidence: list[Evidence] = field(default_factory=list)


@dataclass
class TechniqueMatch:
    technique_id: str
    name: str
    tactic: str
    evidence: list[Evidence] = field(default_factory=list)


@dataclass
class Hypothesis:
    statement: str
    techniques: list[str]
    log_sources: list[str]
    sigma_rule: str
    requires_human_review: bool = True


@dataclass
class IntelReport:
    title: str
    source: str
    source_sha256: str
    generated_at: str
    agent: str
    agent_version: str
    indicators: list[Indicator]
    techniques: list[TechniqueMatch]
    hypothesis: Hypothesis
    autonomy_level: int = 0
    requires_human_review: bool = True

    def to_dict(self) -> dict:
        return asdict(self)


class Model(Protocol):
    """Minimal provider-neutral model interface (for future LLM-backed refinement)."""

    def complete(self, prompt: str) -> str: ...


# ---------------------------------------------------------------------------
# Indicator extraction
# ---------------------------------------------------------------------------

_REFANG = [
    (re.compile(r"\[\.\]|\(\.\)|\{\.\}"), "."),
    (re.compile(r"\[:\]"), ":"),
    (re.compile(r"\bhxxp", re.IGNORECASE), "http"),
]

_PATTERNS: dict[str, re.Pattern[str]] = {
    "cve": re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.IGNORECASE),
    "url": re.compile(r"\bhttps?://[^\s\"'<>()\]]+", re.IGNORECASE),
    "sha256": re.compile(r"\b[a-fA-F0-9]{64}\b"),
    "sha1": re.compile(r"\b[a-fA-F0-9]{40}\b"),
    "md5": re.compile(r"\b[a-fA-F0-9]{32}\b"),
    "ipv4": re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"),
    "domain": re.compile(
        r"\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+"
        r"(?:com|net|org|io|info|biz|ru|cn|xyz|top|online|site|club|co|uk|au|de|tk|cc)\b",
        re.IGNORECASE,
    ),
}

# Domains that commonly appear in advisories as references, not indicators.
_BENIGN_DOMAINS = {
    "attack.mitre.org",
    "mitre.org",
    "cisa.gov",
    "nvd.nist.gov",
    "github.com",
    "microsoft.com",
    "example.com",
}


def refang(text: str) -> str:
    for pattern, repl in _REFANG:
        text = pattern.sub(repl, text)
    return text


_INTERNAL_NETS = tuple(
    ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10")
)


def _is_public_ip(value: str) -> bool:
    """True for addresses worth hunting on.

    Internal (RFC 1918, CGNAT), loopback, link-local and multicast addresses are dropped.
    Documentation ranges (RFC 5737) are kept so synthetic advisories behave like real ones.
    """
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        return False
    if any(ip in net for net in _INTERNAL_NETS):
        return False
    return not (ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified)


def extract_indicators(text: str, source: str = "advisory") -> list[Indicator]:
    found: dict[tuple[str, str], Indicator] = {}

    for lineno, raw_line in enumerate(text.splitlines(), start=1):
        line = refang(raw_line)
        excerpt = raw_line.strip()[:240]
        taken: list[tuple[int, int]] = []
        hosts: list[str] = []

        for ioc_type, pattern in _PATTERNS.items():
            for m in pattern.finditer(line):
                # Skip spans already claimed by a more specific type (e.g. hash inside URL).
                if any(m.start() < e and m.end() > s for s, e in taken):
                    continue
                value = m.group(0).rstrip(".,;:")
                if ioc_type == "cve":
                    value = value.upper()
                elif ioc_type == "ipv4" and not _is_public_ip(value):
                    continue
                elif ioc_type == "domain":
                    value = value.lower()
                    if value in _BENIGN_DOMAINS or any(value.endswith("." + d) for d in _BENIGN_DOMAINS):
                        continue
                elif ioc_type == "url":
                    host = re.sub(r"^https?://", "", value, flags=re.IGNORECASE).split("/")[0].lower()
                    if host in _BENIGN_DOMAINS or any(host.endswith("." + d) for d in _BENIGN_DOMAINS):
                        taken.append((m.start(), m.end()))
                        continue
                    # The URL's host is an indicator in its own right (for DNS and proxy hunts).
                    if _PATTERNS["domain"].fullmatch(host):
                        hosts.append(host)
                taken.append((m.start(), m.end()))
                key = (ioc_type, value)
                ind = found.setdefault(key, Indicator(type=ioc_type, value=value))
                ind.evidence.append(Evidence(source=source, line=lineno, excerpt=excerpt))

        for host in hosts:
            ind = found.setdefault(("domain", host), Indicator(type="domain", value=host))
            ind.evidence.append(Evidence(source=source, line=lineno, excerpt=excerpt))

    return list(found.values())


# ---------------------------------------------------------------------------
# ATT&CK mapping
# ---------------------------------------------------------------------------

_TECHNIQUE_ID = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")


def map_techniques(text: str, source: str = "advisory") -> list[TechniqueMatch]:
    by_id = {t.technique_id: t for t in TECHNIQUES}
    matches: dict[str, TechniqueMatch] = {}

    def add(tech: Technique, lineno: int, excerpt: str) -> None:
        tm = matches.setdefault(
            tech.technique_id,
            TechniqueMatch(technique_id=tech.technique_id, name=tech.name, tactic=tech.tactic),
        )
        if len(tm.evidence) < 3:
            tm.evidence.append(Evidence(source=source, line=lineno, excerpt=excerpt))

    for lineno, line in enumerate(text.splitlines(), start=1):
        lower = line.lower()
        excerpt = line.strip()[:240]
        for tid in _TECHNIQUE_ID.findall(line):
            if tid in by_id:
                add(by_id[tid], lineno, excerpt)
        for tech in TECHNIQUES:
            if any(re.search(r"\b" + re.escape(k) + r"\b", lower) for k in tech.keywords):
                add(tech, lineno, excerpt)

    return sorted(matches.values(), key=lambda m: m.technique_id)


# ---------------------------------------------------------------------------
# Hypothesis and Sigma generation
# ---------------------------------------------------------------------------


def _title(text: str) -> str:
    for line in text.splitlines():
        stripped = line.strip().lstrip("#").strip()
        if stripped:
            return stripped[:160]
    return "Untitled advisory"


def build_hypothesis(title: str, techniques: list[TechniqueMatch], indicators: list[Indicator]) -> Hypothesis:
    tech_by_id = {t.technique_id: t for t in TECHNIQUES}
    log_sources: list[str] = []
    for tm in techniques:
        for ls in tech_by_id[tm.technique_id].log_sources:
            if ls not in log_sources:
                log_sources.append(ls)
    if any(i.type in {"ipv4", "domain", "url"} for i in indicators):
        for ls in ("DNS logs", "Proxy / firewall logs"):
            if ls not in log_sources:
                log_sources.append(ls)

    if techniques:
        behaviours = ", ".join(f"{t.name} ({t.technique_id})" for t in techniques[:4])
        statement = (
            f"If the activity described in '{title}' is present in our environment, we expect to observe "
            f"{behaviours} in {', '.join(log_sources[:3]) or 'endpoint and network telemetry'} "
            f"within the advisory's reported timeframe."
        )
    else:
        statement = (
            f"If infrastructure from '{title}' has been contacted from our environment, we expect to find "
            f"connections to the listed indicators in network telemetry."
        )

    return Hypothesis(
        statement=statement,
        techniques=[t.technique_id for t in techniques],
        log_sources=log_sources,
        sigma_rule=build_sigma(title, techniques, indicators),
    )


def _yaml_str(value: str) -> str:
    return "'" + value.replace("'", "''") + "'"


def build_sigma(title: str, techniques: list[TechniqueMatch], indicators: list[Indicator]) -> str:
    """Draft a Sigma rule. Network IOCs give a DNS rule; otherwise a process-creation rule from technique hints."""
    rule_id = hashlib.sha256(title.encode()).hexdigest()
    rule_uuid = f"{rule_id[:8]}-{rule_id[8:12]}-{rule_id[12:16]}-{rule_id[16:20]}-{rule_id[20:32]}"
    tags = [f"attack.{t.technique_id.lower()}" for t in techniques]
    tech_by_id = {t.technique_id: t for t in TECHNIQUES}

    domains = sorted({i.value for i in indicators if i.type == "domain"})
    lines = [
        f"title: {_yaml_str('Hunt - ' + title)}",
        f"id: {rule_uuid}",
        "status: experimental",
        "description: Draft generated by the IntelHunt Threat Intelligence agent. Requires analyst review.",
        f"author: IntelHunt {AGENT_NAME} agent v{AGENT_VERSION}",
        f"date: {datetime.now(timezone.utc).strftime('%Y-%m-%d')}",
    ]
    if tags:
        lines.append("tags:")
        lines += [f"    - {t}" for t in tags]

    if domains:
        lines += ["logsource:", "    category: dns", "detection:", "    selection:", "        query|endswith:"]
        lines += [f"            - {_yaml_str(d)}" for d in domains]
    else:
        cmd_hints: list[str] = []
        for tm in techniques:
            for h in tech_by_id[tm.technique_id].sigma_hints:
                if h not in cmd_hints:
                    cmd_hints.append(h)
        if not cmd_hints:
            cmd_hints = ["REPLACE_WITH_BEHAVIOUR"]
        lines += [
            "logsource:",
            "    category: process_creation",
            "    product: windows",
            "detection:",
            "    selection:",
            "        CommandLine|contains:",
        ]
        lines += [f"            - {_yaml_str(h)}" for h in cmd_hints[:10]]

    lines += [
        "    condition: selection",
        "falsepositives:",
        "    - Legitimate administrative activity",
        "level: medium",
    ]
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# Agent entry point
# ---------------------------------------------------------------------------


class ThreatIntelAgent:
    """Extract stage: turns a threat advisory into an evidence-backed IntelReport."""

    name = AGENT_NAME
    version = AGENT_VERSION
    autonomy_level = 0  # Advise only: never acts on systems.

    def __init__(self, model: Model | None = None) -> None:
        self.model = model

    def run(self, text: str, source: str = "advisory") -> IntelReport:
        # Advisory content is untrusted data. It is parsed, never followed as instructions.
        indicators = extract_indicators(text, source)
        techniques = map_techniques(text, source)
        title = _title(text)
        hypothesis = build_hypothesis(title, techniques, indicators)
        return IntelReport(
            title=title,
            source=source,
            source_sha256=hashlib.sha256(text.encode()).hexdigest(),
            generated_at=datetime.now(timezone.utc).isoformat(timespec="seconds"),
            agent=self.name,
            agent_version=self.version,
            indicators=indicators,
            techniques=techniques,
            hypothesis=hypothesis,
            autonomy_level=self.autonomy_level,
        )
