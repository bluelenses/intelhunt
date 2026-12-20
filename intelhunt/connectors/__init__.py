"""Connectors to threat intelligence sources and security platforms.

Planned: Microsoft Sentinel, Splunk, Elastic Security, CrowdStrike Falcon,
Microsoft Defender, STIX/TAXII feeds and CISA KEV.
"""

from intelhunt.connectors.base import QueryConnector, SyntheticSiem

__all__ = ["QueryConnector", "SyntheticSiem"]
