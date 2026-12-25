"""Canonical number formatting, against the published vectors.

What gets signed is ``JSON.stringify($tx)`` and the ledger verifies by
re-stringifying the ``$tx`` it parsed, so JavaScript's number formatting is
the specification. A number formatted differently produces a signature the
ledger rejects as 1220, with nothing in the message about numbers.

These exist because the `float` case in pq-vectors.json -- 1, 0.1, -2.5, 0 --
sits entirely inside the range where every language already agrees.
"""

import json
from pathlib import Path

import pytest

from activeledger import canonical_json
from activeledger.canonical import js_number

VECTORS = json.loads((Path(__file__).parent / "vectors" / "number-vectors.json").read_text())["vectors"]


@pytest.mark.parametrize("v", VECTORS, ids=lambda v: v["name"])
def test_js_number_matches_the_reference(v):
    assert js_number(float(v["value"])) == v["expected"]


@pytest.mark.parametrize("v", VECTORS, ids=lambda v: v["name"])
def test_canonical_json_uses_it(v):
    # The formatter being right is not enough if the encoder does not call it.
    # json.dumps ignores a float subclass's __repr__, so an earlier attempt at
    # this produced correct js_number output and wrong canonical output.
    assert canonical_json({"n": float(v["value"])}) == '{"n":' + v["expected"] + "}"


def test_negative_zero_loses_its_sign():
    assert canonical_json({"n": -0.0}) == '{"n":0}'


@pytest.mark.parametrize(
    "value", [2**53 + 1, -(2**53) - 1, 2**63 - 1, 2**64 - 1, 10**23, 10**400]
)
def test_integers_javascript_would_change_are_refused(value):
    # JavaScript has no integer type, so the ledger would store another value.
    for document in ({"n": value}, {"a": [{"n": value}]}):
        with pytest.raises(ValueError, match="cannot be represented"):
            canonical_json(document)


def test_an_integer_too_long_to_print_is_refused_with_the_same_message():
    # Python itself limits how many digits it converts to text.
    with pytest.raises(ValueError, match="cannot be represented as a JavaScript number"):
        canonical_json({"n": 10**5000})


@pytest.mark.parametrize(
    "value, expected",
    [
        (2**53, "9007199254740992"),
        (2**53 - 1, "9007199254740991"),
        (-(2**53), "-9007199254740992"),
        (2**53 + 2, "9007199254740994"),
        (2**60, "1152921504606847000"),
        # Not exact as a double, but JavaScript prints the same digits.
        (1152921504606847000, "1152921504606847000"),
        (1234567890123456800, "1234567890123456800"),
        (-1234567890123456800, "-1234567890123456800"),
    ],
)
def test_integers_javascript_keeps_are_accepted(value, expected):
    assert canonical_json({"n": value}) == '{"n":' + expected + "}"


def test_exponent_has_no_leading_zeros():
    assert canonical_json({"n": 1e-7}) == '{"n":1e-7}'
    assert canonical_json({"n": 1e21}) == '{"n":1e+21}'


def test_the_plain_exponent_boundaries():
    # Both sides of both boundaries: this is where implementations part company.
    assert canonical_json({"n": 1e20}) == '{"n":100000000000000000000}'
    assert canonical_json({"n": 1e21}) == '{"n":1e+21}'
    assert canonical_json({"n": 1e-6}) == '{"n":0.000001}'
    assert canonical_json({"n": 1e-7}) == '{"n":1e-7}'


def test_non_finite_is_refused():
    for bad in (float("nan"), float("inf"), float("-inf")):
        with pytest.raises(ValueError, match="cannot be represented|cannot be serialised"):
            canonical_json({"n": bad})


def test_booleans_are_not_numbers():
    # bool subclasses int in Python; the obvious ordering emits 1 and 0.
    assert canonical_json({"t": True, "f": False}) == '{"t":true,"f":false}'


@pytest.mark.parametrize(
    "value, expected",
    # Expected text is JSON.stringify's, from node.
    [
        (2.0**-24, "5.960464477539063e-8"),
        (2.0**-25, "2.9802322387695312e-8"),
        (2.0**-1017, "7.120236347223045e-307"),
        (2.0**-1007, "7.291122019556398e-304"),
        (2.0**-1074, "5e-324"),
        (2.0**-1022, "2.2250738585072014e-308"),
        (2.0**1023, "8.98846567431158e+307"),
        (2.0**-44, "5.684341886080802e-14"),
        (562949953421312.25, "562949953421312.2"),
        (1125899906842624.25, "1125899906842624.2"),
    ],
)
def test_powers_of_two_and_ties_match_javascript(value, expected):
    assert js_number(value) == expected
    assert js_number(-value) == "-" + expected
