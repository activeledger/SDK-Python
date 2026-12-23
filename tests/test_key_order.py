"""Canonical key order, against the published vectors.

What gets signed is ``JSON.stringify($tx)`` and the ledger verifies by
re-stringifying the ``$tx`` it parsed. JavaScript writes array-index keys
first in ascending order and the rest in insertion order, so a signer that
keeps pure insertion order is rejected as 1220 for ``{"b": 1, "2": 2}``.
"""

import json
from pathlib import Path

import pytest

from activeledger import canonical_json

VECTORS = json.loads((Path(__file__).parent / "vectors" / "key-order-vectors.json").read_text())["vectors"]


def build(spec):
    """Turn a vector's ordered-pairs input into Python values."""
    if isinstance(spec, dict) and "object" in spec:
        return {key: build(item) for key, item in spec["object"]}
    if isinstance(spec, dict) and "array" in spec:
        return [build(item) for item in spec["array"]]
    return spec


@pytest.mark.parametrize("v", VECTORS, ids=lambda v: v["name"])
def test_key_order_matches_the_reference(v):
    assert canonical_json(build(v["input"])) == v["expected"]


def test_int_keys_are_ordered_as_their_string_form():
    assert canonical_json({"b": 1, 2: 2, 1: 3}) == '{"1":3,"2":2,"b":1}'


def test_a_very_long_digit_key_is_not_an_index_and_does_not_raise():
    # int() refuses strings over 4300 digits on Python 3.11+.
    key = "9" * 5000
    assert canonical_json({key: 1, "0": 2}) == '{"0":2,"' + key + '":1}'


def test_keys_that_collide_once_stringified_are_refused():
    with pytest.raises(ValueError, match="appears twice"):
        canonical_json({1: "a", "1": "b"})


@pytest.mark.parametrize("key", [True, 1.0, None, (1,)])
def test_non_str_non_int_keys_are_refused(key):
    with pytest.raises(TypeError):
        canonical_json({key: 1})
