"""Exceptions for the contract-characterization module.

Every failure here is a *loud* failure, mirroring the crypto module's discipline:
a characterization that silently degrades — an endpoint error swallowed, a
throttle hidden — is a forensic defect, so each condition raises rather than
returning a partial-but-unmarked result. The data-source failures (network,
throttle, bad shape) are reused from the crypto module rather than re-declared,
because this module queries the same Etherscan V2 backend.
"""

from __future__ import annotations


class ContractReferenceError(Exception):
    """The case reference did not name a characterizable EVM contract address.

    Raised when ``supports()`` accepted the evidence type but the reference payload
    does not carry a usable ``0x``-prefixed 40-hex EVM address (or names a non-EVM
    chain this module cannot query).
    """
