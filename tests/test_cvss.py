"""Unit tests for the CVSS v3.1 base-score implementation."""
import math

import pytest

from bltf.core.cvss import (
    RULE_CVSS,
    base_score,
    parse_vector,
    rule_cvss,
    score_and_rating,
    severity_rating,
)

# Canonical vectors with their official CVSS v3.1 base scores.
REFERENCE = {
    "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H": 9.8,
    "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N": 7.5,
    "CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N": 6.5,
    "CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:U/C:L/I:N/A:N": 1.8,
    "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N": 6.1,
    "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N": 0.0,
}


@pytest.mark.parametrize("vector,expected", REFERENCE.items())
def test_reference_vectors(vector, expected):
    assert base_score(vector) == pytest.approx(expected, abs=1e-9)


def test_severity_rating_bands():
    assert severity_rating(0.0) == "None"
    assert severity_rating(3.9) == "Low"
    assert severity_rating(4.0) == "Medium"
    assert severity_rating(6.9) == "Medium"
    assert severity_rating(7.0) == "High"
    assert severity_rating(8.9) == "High"
    assert severity_rating(9.0) == "Critical"
    assert severity_rating(10.0) == "Critical"


def test_parse_vector_missing_metric():
    with pytest.raises(ValueError):
        parse_vector("CVSS:3.1/AV:N/AC:L")


def test_every_rule_has_a_valid_cvss():
    for rid, vector in RULE_CVSS.items():
        info = score_and_rating(vector)
        assert 0.0 <= info["base_score"] <= 10.0
        assert info["severity"] in {"None", "Low", "Medium", "High", "Critical"}
        assert rule_cvss(rid)["vector"] == vector


def test_unknown_rule_has_no_cvss():
    assert rule_cvss("BR-999") == {}
