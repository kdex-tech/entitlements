"""Runs conformance/contextual.json, the normative cross-port vector file
(SPEC.md, Conformance). Every port runs every row."""

import json
from pathlib import Path

import pytest

from entitlements import (
    EntitlementsChecker,
    InvalidBoundValueError,
    InvalidEntitlementError,
    InvalidResourceNameError,
    Pattern,
    UnboundPlaceholderError,
    WildcardRequirementError,
    compact,
    encode_resource_name,
    is_canonical_resource_name,
    validate_entitlement,
    validate_requirement,
    verify_attenuation,
)

VECTORS = json.loads(
    (Path(__file__).resolve().parents[2] / "conformance" / "contextual.json").read_text(encoding="utf-8")
)


def rows(section, key="name"):
    return pytest.mark.parametrize("row", VECTORS[section], ids=[str(r[key]) for r in VECTORS[section]])


def checker(strict):
    return EntitlementsChecker([], "bearer").with_strict_requirements(strict)


@rows("match")
def test_match(row):
    got = checker(row["strict"]).verify({"bearer": row["held"]}, [{"bearer": [row["requirement"]]}])
    assert got == row["expect"]


@rows("match")
def test_parse_once_matches_verify(row):
    c = checker(row["strict"])
    ents = {"bearer": row["held"]}
    reqs = [{"bearer": [row["requirement"]]}]
    assert c.verify_parsed_entitlements(c.parse_entitlements(ents), reqs) == c.verify(ents, reqs)


@rows("dominates")
def test_dominates(row):
    assert (verify_attenuation([row["held"]], [row["requested"]]) is None) == row["expect"]


@rows("compact")
def test_compact(row):
    assert compact(row["input"]) == row["expect"]


_BIND_ERRORS = {
    UnboundPlaceholderError: "unbound_placeholder",
    InvalidBoundValueError: "invalid_bound_value",
    WildcardRequirementError: "wildcard_requirement",
}


@rows("bind")
def test_bind(row):
    c = checker(row["strict"])
    reqs = [{"bearer": [row["requirement"]]}]
    if "error" in row:
        with pytest.raises(tuple(_BIND_ERRORS)) as exc:
            c.bind_requirements(reqs, row["binding"])
        assert _BIND_ERRORS[type(exc.value)] == row["error"]
    else:
        assert c.bind_requirements(reqs, row["binding"])[0]["bearer"][0] == row["expect"]


@rows("wildcard_requirements")
def test_wildcard_requirements(row):
    assert checker(False).wildcard_requirements([{"bearer": row["requirements"]}]) == row["expect"]


def _reason(fn, s):
    try:
        fn(s)
    except InvalidEntitlementError as e:
        return e.reason.value
    return None


@rows("validate")
def test_validate(row):
    assert _reason(validate_entitlement, row["input"]) == row["entitlement"]
    assert _reason(validate_requirement, row["input"]) == row["requirement"]


@rows("encode", key="input")
def test_encode(row):
    if row.get("error"):
        with pytest.raises(InvalidResourceNameError):
            encode_resource_name(row["input"])
    else:
        assert encode_resource_name(row["input"]) == row["expect"]


@rows("verify_resource")
def test_verify_resource(row):
    got = checker(row["strict"]).verify_resource(
        {"bearer": row["held"]}, row["resource"], row["resource_name"], row["verb"]
    )
    assert got is row["expect"]


def test_ill_formed_names_have_no_encoding():
    # A lone surrogate has no UTF-8 encoding: refuse it rather than raise an
    # unrelated UnicodeEncodeError (encoder) or crash (canonical check).
    with pytest.raises(InvalidResourceNameError):
        encode_resource_name("\ud800")
    assert is_canonical_resource_name("\ud800") is False


def test_public_predicates_see_contexts():
    p = Pattern.parse("vector_stores:{vs}@tags:a:read")
    assert p.has_placeholder
    assert p.placeholder is None  # still the resourceName only
    w = Pattern.parse("vector_stores:*@tags:a:read")
    assert w.has_wildcard_name
    assert not w.is_wildcard_name  # still the resourceName only


def test_verify_resource_does_not_mutate_requirements():
    reqs = [{"bearer": ["x"]}]
    checker(False).verify_resource({"bearer": ["x", "pages:a:read"]}, "pages", "a", "read", reqs)
    assert reqs == [{"bearer": ["x"]}]


@rows("canonical", key="input")
def test_canonical(row):
    assert is_canonical_resource_name(row["input"]) is row["expect"]
