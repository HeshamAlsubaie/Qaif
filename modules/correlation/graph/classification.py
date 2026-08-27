"""Strong- vs weak-identity classification of the §5 canonical entity types.

This is the single, documented, reviewable place the graph-build reads to decide, for each
canonical type, whether *the normalized value IS the identity* (STRONG → merge one node per
``(type, normalized_value)``) or whether *a shared value is NOT proof of identity* (WEAK →
never auto-merge; a shared value only earns a probabilistic ``SAME_AS`` link a human confirms).

It is a constant, not scattered ``if``/``else``: the planner takes a :class:`Classification`
(defaulting to :data:`DEFAULT_CLASSIFICATION`) so the split is explicit, injectable, and tested.
A module-load invariant asserts every :class:`~core.contracts.EntityType` is classified exactly
once — so adding a new §5 type without deciding its identity strength fails loudly here, never
silently defaulting to a wrong merge.

The split (flagged for review):

STRONG — the normalized value is a technical/cryptographic identifier; equality means the same
real-world thing, and merging is the cross-source correlation the platform exists for:

* ``IP``, ``Domain``, ``URL`` — normalized network identifiers (contract-canonicalized).
* ``FileHash``, ``WebResource`` — content hashes (same hash ⇒ same bytes).
* ``Wallet``, ``Transaction`` — EIP-55 address / txid.
* ``EmailAddress`` — a mailbox address.
* ``PhoneNumber`` — E.164 line.
* ``OnionAddress`` — hash-derived hidden-service address.
* ``AccessKey``, ``OAuthApp``, ``SessionToken`` — unique technical credential/app/token ids.
* ``CloudResource`` — a globally-unique resource id (ARN/resource-id).
* ``MitreTechnique`` — a stable ATT&CK id (e.g. ``T1055``).
* ``Mutex`` — a mutex-name IOC (see the STRONG-assumption note below).
* ``EmailMessage`` — keyed by Message-ID / content hash.
* ``LeakedCredential`` — an exact leaked credential record (same string ⇒ same leak entry).

WEAK — the normalized value is a human name, handle, label, or a technical string that RECURS
across unrelated samples; a shared value is a *lead*, not identity, so distinct nodes stay
distinct and a ``SAME_AS`` is emitted for a human to confirm/reject:

* ``VictimOrg``, ``ThreatActor``, ``Campaign``, ``MalwareFamily`` — org/actor/campaign/family
  names and labels (naming is unstandardized; two "Acme"s are not one org).
* ``Alias``, ``Identity``, ``Account`` — handles, people, usernames (reused across systems).
* ``Device`` — hostnames repeat (``DESKTOP-01``).
* ``Process`` — a process *name* (``svchost.exe``) is not a process *instance*.
* ``RegistryKey`` — registry paths (e.g. ``HKLM\\...\\Run``) are shared by THOUSANDS of unrelated
  samples. Merging on a common path would fabricate connections between unrelated cases — the
  exact error the split exists to prevent. A shared registry path is a lead, never identity.

Borderline calls deliberately made and flagged:

* ``Mutex`` is STRONG, but ONLY safe under the assumption that mutex values are high-entropy /
  GUID-like (many families do use a unique GUID mutex, which then IS a strong fingerprint). A
  generic mutex name (``Global\\Mutant``) shares ``RegistryKey``'s collision problem. A future
  refinement may make Mutex CONDITIONAL on value entropy; that logic is NOT implemented here —
  this is only the note. If mutex data proves low-entropy in practice, move it to WEAK too.
* ``EmailMessage``/``CloudResource``/``LeakedCredential`` are STRONG on the assumption their
  emitting module keys ``normalized_value`` by a unique id/hash — if a module instead keys one of
  these by a non-unique field, move it to WEAK here (one edit, one place). ``Process``/``Device``/
  ``Account``/``RegistryKey`` are WEAK precisely because their values recur without implying
  identity.
"""

from __future__ import annotations

from dataclasses import dataclass

from core.contracts import EntityType

# The identity-class labels a node carries (a property distinct from its confirmed/probabilistic
# tier — identity strength and evidential tier are orthogonal axes).
STRONG = "strong"
WEAK = "weak"

# STRONG-identity types: MERGE one node per (case, type, normalized_value).
STRONG_IDENTITY_TYPES: frozenset[EntityType] = frozenset(
    {
        EntityType.IP,
        EntityType.DOMAIN,
        EntityType.URL,
        EntityType.FILE_HASH,
        EntityType.WEB_RESOURCE,
        EntityType.WALLET,
        EntityType.TRANSACTION,
        EntityType.EMAIL_ADDRESS,
        EntityType.EMAIL_MESSAGE,
        EntityType.PHONE_NUMBER,
        EntityType.ACCESS_KEY,
        EntityType.OAUTH_APP,
        EntityType.SESSION_TOKEN,
        EntityType.CLOUD_RESOURCE,
        EntityType.ONION_ADDRESS,
        EntityType.MUTEX,
        EntityType.MITRE_TECHNIQUE,
        EntityType.LEAKED_CREDENTIAL,
    }
)

# WEAK-identity types: never auto-merge; a shared value yields a probabilistic SAME_AS lead.
WEAK_IDENTITY_TYPES: frozenset[EntityType] = frozenset(
    {
        EntityType.ACCOUNT,
        EntityType.IDENTITY,
        EntityType.DEVICE,
        EntityType.PROCESS,
        EntityType.ALIAS,
        EntityType.VICTIM_ORG,
        EntityType.THREAT_ACTOR,
        EntityType.CAMPAIGN,
        EntityType.MALWARE_FAMILY,
        EntityType.REGISTRY_KEY,
    }
)


@dataclass(frozen=True)
class Classification:
    """An injectable strong/weak split. Defaults to the documented module constant.

    The planner receives one of these rather than reading globals directly, so the split is a
    reviewable value that a test can override — proving the behaviour is *driven by the
    constant*, not hardcoded inline.
    """

    strong_types: frozenset[EntityType]
    weak_types: frozenset[EntityType]

    def __post_init__(self) -> None:
        overlap = self.strong_types & self.weak_types
        if overlap:
            raise ValueError(
                f"a type cannot be both strong and weak: {sorted(t.value for t in overlap)}"
            )

    def identity_class(self, entity_type: str) -> str:
        """Return ``"strong"`` or ``"weak"`` for a canonical type name.

        An unknown/unclassified type name defaults to WEAK — the forensically safe choice: an
        entity whose identity strength is not understood must never be auto-merged on its value.
        """
        try:
            canonical = EntityType(entity_type)
        except ValueError:
            return WEAK
        if canonical in self.strong_types:
            return STRONG
        if canonical in self.weak_types:
            return WEAK
        return WEAK  # classified type not placed in either set — treat conservatively

    def is_strong(self, entity_type: str) -> bool:
        return self.identity_class(entity_type) == STRONG


DEFAULT_CLASSIFICATION = Classification(
    strong_types=STRONG_IDENTITY_TYPES, weak_types=WEAK_IDENTITY_TYPES
)


def _assert_every_type_classified() -> None:
    """Fail loudly at import if any §5 type is unclassified or double-classified (schema drift)."""
    all_types = set(EntityType)
    classified = STRONG_IDENTITY_TYPES | WEAK_IDENTITY_TYPES
    missing = all_types - classified
    if missing:
        raise RuntimeError(
            "every EntityType must be classified strong or weak in classification.py; missing: "
            f"{sorted(t.value for t in missing)}"
        )
    overlap = STRONG_IDENTITY_TYPES & WEAK_IDENTITY_TYPES
    if overlap:
        raise RuntimeError(
            f"a type is classified as BOTH strong and weak: {sorted(t.value for t in overlap)}"
        )


_assert_every_type_classified()
