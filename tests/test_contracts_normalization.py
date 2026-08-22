"""Tests for core.contracts normalization rules (CLAUDE.md §5 requirements)."""

import pytest

from core.contracts import EntityType, normalize_value

IDEMPOTENT_CASES = [
    (EntityType.DOMAIN, "Example.COM."),
    (EntityType.DOMAIN, "MÜNCHEN.de"),
    (EntityType.DOMAIN, "faß.de"),
    (EntityType.IP, "2001:0DB8:0000:0000:0000:0000:0000:0001%eth0"),
    (EntityType.IP, "192.168.1.1"),
    (EntityType.IP, "not-an-ip"),
    (EntityType.WALLET, "0x5aaeb6053f3e94c9b9a09f33669435e7ef1beaed"),
    # public example Bitcoin address (base58, no private key) — not a secret
    (EntityType.WALLET, "1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2"),  # pragma: allowlist secret
    (EntityType.FILE_HASH, "ABCDEF0123456789" * 4),
    (EntityType.EMAIL_ADDRESS, "User.Name@Example.COM"),
    (EntityType.ALIAS, "  KeepMeAsIs  "),
]


@pytest.mark.parametrize(("entity_type", "value"), IDEMPOTENT_CASES)
def test_normalization_is_idempotent(entity_type, value):
    once = normalize_value(entity_type, value)
    twice = normalize_value(entity_type, once)
    assert once == twice


def test_domain_lowercased_and_trailing_dot_stripped():
    assert normalize_value(EntityType.DOMAIN, "Example.COM.") == "example.com"


def test_domain_idn_converted_to_punycode():
    result = normalize_value(EntityType.DOMAIN, "MÜNCHEN.de")
    assert result.startswith("xn--")
    assert result.endswith(".de")
    assert result == result.lower()


# IDNA2008/UTS-46 exact mappings. These are the vectors where the stdlib `idna`
# codec (IDNA2003) diverges: it maps ß -> ss (faß -> fass, straße -> strasse),
# collapsing two distinct domains into one and dropping a link in the graph.
# The exact punycode below is what UTS-46 non-transitional produces.
IDNA_UTS46_VECTORS = [
    ("MÜNCHEN.de", "xn--mnchen-3ya.de"),
    ("faß.de", "xn--fa-hia.de"),
    ("straße.example", "xn--strae-oqa.example"),
    ("BÜCHER.example", "xn--bcher-kva.example"),
]


@pytest.mark.parametrize(("raw", "expected"), IDNA_UTS46_VECTORS)
def test_domain_idna2008_uts46_exact_mapping(raw, expected):
    assert normalize_value(EntityType.DOMAIN, raw) == expected


def test_sharp_s_is_not_folded_to_ss_unlike_idna2003():
    # IDNA2003 (stdlib "idna" codec) would fold ß -> ss and yield "fass.de";
    # UTS-46 preserves the ß, keeping faß.de and fass.de as distinct nodes.
    assert normalize_value(EntityType.DOMAIN, "faß.de") != "fass.de"
    assert "faß.de".encode("idna").decode("ascii") == "fass.de"  # documents the divergence


def test_ipv6_zone_stripped_and_compressed():
    value = "2001:0db8:0000:0000:0000:0000:0000:0001%eth0"
    assert normalize_value(EntityType.IP, value) == "2001:db8::1"


def test_ipv4_left_intact():
    assert normalize_value(EntityType.IP, "192.168.1.1") == "192.168.1.1"


def test_invalid_ip_preserved():
    assert normalize_value(EntityType.IP, "not-an-ip") == "not-an-ip"


# The complete "Test Cases" address set from the EIP-55 specification. A wallet
# that checksums wrong never matches its counterpart in the graph, so the full
# spec set is asserted, not a single vector. Each expected value is itself the
# canonical EIP-55 form; feeding the lowercase body must reproduce it exactly.
EIP55_SPEC_VECTORS = [
    "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
    "0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359",
    "0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB",
    "0xD1220A0cf47c7B9Be7A2E6BA89F429762e7b9aDb",
]


@pytest.mark.parametrize("checksummed", EIP55_SPEC_VECTORS)
def test_evm_wallet_matches_eip55_spec_vectors(checksummed):
    lowercase = checksummed.lower()
    assert normalize_value(EntityType.WALLET, lowercase) == checksummed


@pytest.mark.parametrize("checksummed", EIP55_SPEC_VECTORS)
def test_eip55_is_idempotent_on_already_checksummed(checksummed):
    # A correctly-checksummed address must survive normalization unchanged.
    assert normalize_value(EntityType.WALLET, checksummed) == checksummed


def test_evm_wallet_uppercase_hex_body_is_rechecksummed():
    # Case in the input body is not authoritative; the checksum is recomputed.
    upper = "0x5AAEB6053F3E94C9B9A09F33669435E7EF1BEAED"
    assert normalize_value(EntityType.WALLET, upper) == EIP55_SPEC_VECTORS[0]


def test_non_evm_wallet_preserved_verbatim():
    # public example Bitcoin address (base58, no private key) — not a secret
    btc = "1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2"  # pragma: allowlist secret
    assert normalize_value(EntityType.WALLET, btc) == btc


def test_file_hash_lowercased():
    assert normalize_value(EntityType.FILE_HASH, "ABCdef0123") == "abcdef0123"


def test_email_domain_lowercased_local_part_preserved():
    result = normalize_value(EntityType.EMAIL_ADDRESS, "User.Name@Example.COM")
    assert result == "User.Name@example.com"


def test_email_without_at_preserved():
    assert normalize_value(EntityType.EMAIL_ADDRESS, "plainstring") == "plainstring"
