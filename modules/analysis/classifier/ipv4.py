"""IPv4 pinning for the classifier's reputation-source calls (docs/ENVIRONMENT.md §14).

The pin is not classifier-specific: the OSINT module (``analysis.osint``) needs the
identical socket-layer IPv4 pin for *its* reputation hosts. To avoid duplicating the
logic, the single implementation now lives in the shared crypto egress layer
(:mod:`modules.analysis.crypto.ipv4`, alongside ``JsonHttpClient``) and is re-exported
here so the classifier's existing ``from .ipv4 import pin_ipv4`` import — and its tests —
keep working unchanged.
"""

from __future__ import annotations

from modules.analysis.crypto.ipv4 import pin_ipv4

__all__ = ["pin_ipv4"]
