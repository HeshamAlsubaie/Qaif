"""Tests for core.contracts.entity — Entity model and its validation rules."""

import math
from datetime import UTC, datetime, timedelta, timezone
from zoneinfo import ZoneInfo

import pytest
from pydantic import ValidationError

from core.contracts import Entity, EntityType

AWARE = datetime(2024, 1, 1, 12, 0, 0, tzinfo=UTC)
NAIVE = datetime(2024, 1, 1, 12, 0, 0)  # noqa: DTZ001 (intentionally naive)

CANONICAL_TYPES = {
    "IP",
    "Domain",
    "URL",
    "FileHash",
    "WebResource",
    "Wallet",
    "Transaction",
    "EmailAddress",
    "EmailMessage",
    "PhoneNumber",
    "Account",
    "Identity",
    "AccessKey",
    "OAuthApp",
    "SessionToken",
    "CloudResource",
    "Device",
    "Process",
    "Mutex",
    "RegistryKey",
    "Alias",
    "OnionAddress",
    "LeakedCredential",
    "VictimOrg",
    "ThreatActor",
    "Campaign",
    "MitreTechnique",
    "MalwareFamily",
}


def make_entity(**overrides):
    base = {
        "entity_type": EntityType.IP,
        "value": "1.2.3.4",
        "first_seen": AWARE,
        "last_seen": AWARE,
        "source_module": "test.module",
    }
    base.update(overrides)
    return Entity(**base)


def test_entity_type_enum_is_exactly_the_canonical_set():
    assert {member.value for member in EntityType} == CANONICAL_TYPES
    assert len(EntityType) == 28  # not one more, not one fewer


def test_minimal_confirmed_entity():
    entity = make_entity()
    assert entity.confidence is None
    assert entity.normalized_value == "1.2.3.4"


def test_entity_is_frozen():
    entity = make_entity()
    with pytest.raises(ValidationError):
        entity.value = "9.9.9.9"


def test_naive_first_seen_rejected():
    with pytest.raises(ValidationError):
        make_entity(first_seen=NAIVE)


def test_naive_last_seen_rejected():
    with pytest.raises(ValidationError):
        make_entity(last_seen=NAIVE)


def test_non_utc_aware_is_converted_to_utc():
    plus_two = datetime(2024, 1, 1, 14, 0, 0, tzinfo=timezone(timedelta(hours=2)))
    entity = make_entity(first_seen=plus_two)
    assert entity.first_seen.utcoffset() == timedelta(0)
    assert entity.first_seen == AWARE  # same instant


# --- R8: original timezone must be preserved in a companion field ---


def test_utc_input_records_utc_provenance():
    entity = make_entity()
    assert entity.first_seen_original_tz == "UTC"
    assert entity.last_seen_original_tz == "UTC"


def test_plus_three_lands_as_utc_and_offset_is_retrievable():
    # A +03:00 timestamp: the instant lands as correct UTC AND the original
    # offset is retrievable for provenance (R8) — conversion never discards it.
    plus_three = datetime(2024, 1, 1, 15, 0, 0, tzinfo=timezone(timedelta(hours=3)))
    entity = make_entity(first_seen=plus_three, last_seen=plus_three)
    assert entity.first_seen == datetime(2024, 1, 1, 12, 0, 0, tzinfo=UTC)
    assert entity.first_seen.utcoffset() == timedelta(0)
    assert entity.first_seen_original_tz == "+03:00"
    assert entity.last_seen_original_tz == "+03:00"


def test_negative_offset_recorded():
    minus_0930 = datetime(2024, 1, 1, 2, 30, 0, tzinfo=timezone(timedelta(hours=-9, minutes=-30)))
    entity = make_entity(first_seen=minus_0930)
    assert entity.first_seen == datetime(2024, 1, 1, 12, 0, 0, tzinfo=UTC)
    assert entity.first_seen_original_tz == "-09:30"


def test_iana_zone_name_recorded_when_available():
    # A ZoneInfo carries an IANA key; that is richer provenance than a bare
    # offset (it survives DST), so it is what gets recorded.
    moscow = datetime(2024, 1, 1, 15, 0, 0, tzinfo=ZoneInfo("Europe/Moscow"))  # UTC+3
    entity = make_entity(first_seen=moscow, last_seen=moscow)
    assert entity.first_seen == datetime(2024, 1, 1, 12, 0, 0, tzinfo=UTC)
    assert entity.first_seen_original_tz == "Europe/Moscow"


def test_events_from_different_zones_sort_on_a_shared_timeline():
    # An event at 15:00 in Moscow (12:00Z) precedes one at 14:00Z, and each
    # keeps its own zone provenance. This is the whole point of normalizing to
    # UTC at ingest (R8) while retaining the source zone.
    moscow_event = make_entity(
        first_seen=datetime(2024, 1, 1, 15, 0, 0, tzinfo=ZoneInfo("Europe/Moscow"))
    )
    utc_event = make_entity(first_seen=datetime(2024, 1, 1, 14, 0, 0, tzinfo=UTC))
    ordered = sorted([utc_event, moscow_event], key=lambda e: e.first_seen)
    assert ordered == [moscow_event, utc_event]
    assert moscow_event.first_seen_original_tz == "Europe/Moscow"
    assert utc_event.first_seen_original_tz == "UTC"


def test_provenance_survives_model_dump_round_trip():
    # model_dump() emits the already-UTC datetime plus the companion field;
    # reconstructing must not overwrite the recorded zone with "UTC".
    plus_three = datetime(2024, 1, 1, 15, 0, 0, tzinfo=timezone(timedelta(hours=3)))
    entity = make_entity(first_seen=plus_three, last_seen=plus_three)
    rebuilt = Entity(**entity.model_dump())
    assert rebuilt.first_seen == entity.first_seen
    assert rebuilt.first_seen_original_tz == "+03:00"
    assert rebuilt.last_seen_original_tz == "+03:00"


def test_confidence_above_one_rejected():
    with pytest.raises(ValidationError):
        make_entity(confidence=1.5)


def test_confidence_negative_rejected():
    with pytest.raises(ValidationError):
        make_entity(confidence=-0.01)


def test_confidence_nan_rejected():
    with pytest.raises(ValidationError):
        make_entity(confidence=math.nan)


def test_confidence_in_range_accepted():
    assert make_entity(confidence=0.5).confidence == 0.5


def test_invalid_entity_type_rejected():
    with pytest.raises(ValidationError):
        make_entity(entity_type="NotAType")


def test_empty_value_rejected():
    with pytest.raises(ValidationError):
        make_entity(value="")


def test_empty_source_module_rejected():
    with pytest.raises(ValidationError):
        make_entity(source_module="")


def test_normalized_value_is_computed_and_overrides_caller_input():
    entity = make_entity(
        entity_type=EntityType.DOMAIN, value="Example.COM.", normalized_value="WRONG"
    )
    assert entity.normalized_value == "example.com"


def test_unknown_field_rejected():
    with pytest.raises(ValidationError):
        make_entity(surprise="x")


# --- PhoneNumber / MalwareFamily normalization (§5 additions, Prompt 2.7 batch) ---


def test_phone_number_e164_normalization_is_idempotent():
    from core.contracts import normalize_value

    once = normalize_value(EntityType.PHONE_NUMBER, "+1 (415) 555-2671")
    assert once == "+14155552671"  # E.164 — country code present via leading '+'
    assert normalize_value(EntityType.PHONE_NUMBER, once) == once  # idempotent


def test_phone_number_international_00_prefix_becomes_e164():
    from core.contracts import normalize_value

    result = normalize_value(EntityType.PHONE_NUMBER, "00 44 20 7946 0958")
    assert result == "+442079460958"
    assert normalize_value(EntityType.PHONE_NUMBER, result) == result  # idempotent


def test_phone_number_without_country_is_digit_stripped_not_guessed():
    from core.contracts import normalize_value

    # No '+'/'00' -> country not determinable. Digit-stripped, no invented '+'.
    result = normalize_value(EntityType.PHONE_NUMBER, "(415) 555-2671")
    assert result == "4155552671"
    assert not result.startswith("+")  # the absence of '+' records "no country"
    assert normalize_value(EntityType.PHONE_NUMBER, result) == result  # idempotent


def test_phone_number_entity_stores_raw_value_and_e164_normalized():
    entity = make_entity(entity_type=EntityType.PHONE_NUMBER, value="+1 415 555 2671")
    assert entity.value == "+1 415 555 2671"  # raw form preserved
    assert entity.normalized_value == "+14155552671"  # E.164 join key


def test_malware_family_normalizes_to_lowercase_and_does_not_resolve_aliases():
    from core.contracts import normalize_value

    assert normalize_value(EntityType.MALWARE_FAMILY, "Emotet") == "emotet"
    # Aliases are a correlation concern, not canonicalization: Geodo stays Geodo.
    assert normalize_value(EntityType.MALWARE_FAMILY, "Geodo") == "geodo"
    assert normalize_value(EntityType.MALWARE_FAMILY, "emotet") == "emotet"  # idempotent


# --- WebResource: identity is the content SHA-256 (§5 addition, single, C3) ---


def test_web_resource_normalized_value_is_content_sha256():
    import hashlib

    from core.contracts import normalize_value

    content_a = b"<html>original page</html>"
    hash_a = hashlib.sha256(content_a).hexdigest()

    # value is the content hash; passed uppercase to prove lowercasing. Source URL
    # and fetch time are provenance attributes, not the identity.
    resource_a = make_entity(
        entity_type=EntityType.WEB_RESOURCE,
        value=hash_a.upper(),
        attributes={"source_url": "http://site.example/x", "fetched_at": "2026-08-26T00:00:00Z"},
    )
    assert resource_a.normalized_value == hash_a  # lowercase hex content SHA-256
    assert all(c in "0123456789abcdef" for c in resource_a.normalized_value)
    # Idempotent.
    assert normalize_value(EntityType.WEB_RESOURCE, resource_a.normalized_value) == hash_a


def test_web_resource_correlates_on_content_not_url():
    import hashlib

    content = b"<html>same bytes</html>"
    other_content = b"<html>different bytes</html>"
    hash_same = hashlib.sha256(content).hexdigest()
    hash_other = hashlib.sha256(other_content).hexdigest()

    # Same URL, DIFFERENT bytes (e.g. a page changing over time) -> different nodes.
    from_url_v1 = make_entity(
        entity_type=EntityType.WEB_RESOURCE,
        value=hash_same,
        attributes={"source_url": "http://site.example/page"},
    )
    from_url_v2 = make_entity(
        entity_type=EntityType.WEB_RESOURCE,
        value=hash_other,
        attributes={"source_url": "http://site.example/page"},
    )
    assert from_url_v1.normalized_value != from_url_v2.normalized_value

    # SAME bytes captured from a DIFFERENT URL -> one node (correlates on content).
    from_mirror = make_entity(
        entity_type=EntityType.WEB_RESOURCE,
        value=hash_same,
        attributes={"source_url": "http://mirror.example/copy"},
    )
    assert from_mirror.normalized_value == from_url_v1.normalized_value
