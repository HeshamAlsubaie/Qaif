"""Extract MITRE ATT&CK technique ids from Sigma rules.

Sigma rules tag the techniques they detect with ``attack.tNNNN`` (and sub-techniques
``attack.tNNNN.NNN``) entries in their ``tags`` list. This pulls those out and
normalizes them to canonical ATT&CK ids (``T1055``, ``T1055.001``) so the module
can emit :class:`EntityType.MITRE_TECHNIQUE` entities from ingested Sigma content.
Non-technique ATT&CK tags (tactics like ``attack.execution``) are ignored.
"""

from __future__ import annotations

import re

import yaml

# attack.t1055 / attack.t1055.001 -> T1055 / T1055.001 (case-insensitive tag).
_TECHNIQUE_TAG = re.compile(r"^attack\.(t\d{4}(?:\.\d{3})?)$", re.IGNORECASE)


def _from_tags(tags: object) -> list[str]:
    techniques: list[str] = []
    if not isinstance(tags, list):
        return techniques
    for tag in tags:
        if isinstance(tag, str):
            match = _TECHNIQUE_TAG.match(tag.strip())
            if match:
                technique = match.group(1).upper()
                if technique not in techniques:
                    techniques.append(technique)
    return techniques


def extract_techniques(sigma_text: str) -> list[str]:
    """Return the ATT&CK technique ids tagged in *sigma_text* (a Sigma YAML rule).

    Handles a single rule or a multi-document YAML stream. A rule that does not
    parse as YAML, or carries no ``attack.tNNNN`` tags, yields an empty list —
    Sigma without technique tags simply contributes no MitreTechnique entities.
    """
    techniques: list[str] = []
    try:
        documents = list(yaml.safe_load_all(sigma_text))
    except yaml.YAMLError:
        return techniques
    for document in documents:
        if isinstance(document, dict):
            for technique in _from_tags(document.get("tags")):
                if technique not in techniques:
                    techniques.append(technique)
    return techniques
