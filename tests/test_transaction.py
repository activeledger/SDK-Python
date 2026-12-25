import base64
import json

import pytest

from activeledger.canonical import canonical_bytes, canonical_json
from activeledger.keys import KeyType
from activeledger.transaction import TransactionBuilder, onboard_transaction


class StubSigner:
    """A Signer that needs no crypto, so these tests run without the extra."""

    def __init__(self, key_type=KeyType.ML_DSA_65, public="PUBLICKEY"):
        self._key_type = key_type
        self._public = public
        self.signed = []

    @property
    def key_type(self):
        return self._key_type

    @property
    def public_key(self):
        return self._public

    def sign(self, message: bytes) -> bytes:
        self.signed.append(message)
        return b"SIGNATURE-" + message[:8]


def test_onboard_is_selfsign_and_keyed_by_label():
    # $sigs is keyed by the $i LABEL, not a stream id - there is no stream
    # yet. This is the most likely first integration failure in any port.
    tx = onboard_transaction(StubSigner())
    assert tx.self_sign is True
    assert set(tx.sigs) == {"identity"}
    assert set(tx.body["$i"]) == {"identity"}


def test_onboard_always_carries_an_explicit_type():
    # The ledger defaults a missing type to "rsa" and then verifies RSA
    # against a base64 post-quantum blob, reported as 1220.
    tx = onboard_transaction(StubSigner(KeyType.FALCON_512))
    assert tx.body["$i"]["identity"]["type"] == "falcon-512"


def test_onboard_signature_covers_the_body_not_the_envelope():
    signer = StubSigner()
    tx = onboard_transaction(signer)
    assert signer.signed == [canonical_bytes(tx.body)]
    assert signer.signed[0] != canonical_bytes(tx.envelope())


def test_custom_label_used_for_input_and_signature():
    tx = onboard_transaction(StubSigner(), label="mylabel")
    assert set(tx.sigs) == {"mylabel"} and set(tx.body["$i"]) == {"mylabel"}


def test_signed_bytes_are_the_canonical_body():
    tx = onboard_transaction(StubSigner())
    assert tx.signed_bytes() == canonical_json(tx.body).encode("utf-8")


def test_builder_requires_namespace_contract_and_signer():
    signer = StubSigner()
    with pytest.raises(ValueError, match="namespace"):
        TransactionBuilder().contract("c").input("s", signer).build()
    with pytest.raises(ValueError, match="contract"):
        TransactionBuilder().namespace("n").input("s", signer).build()
    with pytest.raises(ValueError, match="input"):
        TransactionBuilder().namespace("n").contract("c").build()


def test_builder_preserves_insertion_order():
    tx = (
        TransactionBuilder()
        .namespace("default")
        .contract("demo")
        .input("streamA", StubSigner(), {"zebra": 1, "alpha": 2})
        .build()
    )
    body = canonical_json(tx.body)
    assert body.index("zebra") < body.index("alpha")


def test_readonly_adds_dollar_r_only_when_used():
    signer = StubSigner()
    without = TransactionBuilder().namespace("n").contract("c").input("s", signer).build()
    assert "$r" not in without.body

    with_r = (
        TransactionBuilder().namespace("n").contract("c")
        .input("s", signer).readonly("target", "streamXYZ").build()
    )
    assert with_r.body["$r"] == {"target": "streamXYZ"}


def test_entry_emitted_only_when_set():
    signer = StubSigner()
    assert "$entry" not in TransactionBuilder().namespace("n").contract("c").input("s", signer).build().body
    tx = TransactionBuilder().namespace("n").contract("c").entry("update").input("s", signer).build()
    assert tx.body["$entry"] == "update"


def test_outputs_included_only_when_present():
    signer = StubSigner()
    tx = (
        TransactionBuilder().namespace("n").contract("c")
        .input("s", signer).output("target", {"message": "hi"}).build()
    )
    assert tx.body["$o"] == {"target": {"message": "hi"}}


def test_multiple_inputs_each_get_a_signature():
    a, b = StubSigner(), StubSigner(KeyType.FALCON_512)
    tx = (
        TransactionBuilder().namespace("n").contract("c")
        .input("streamA", a).input("streamB", b).build()
    )
    assert list(tx.sigs) == ["streamA", "streamB"]
    # Both signed the identical body.
    assert a.signed[0] == b.signed[0] == tx.signed_bytes()


def test_non_ascii_payload_signs_the_canonical_bytes():
    signer = StubSigner()
    tx = (
        TransactionBuilder().namespace("default").contract("demo")
        .input("streamA", signer, {"note": "café 日本語"}).build()
    )
    serialised = tx.signed_bytes().decode("utf-8")
    assert "café" in serialised
    assert "\\u00e9" not in serialised


def test_envelope_is_submittable_json():
    tx = onboard_transaction(StubSigner())
    envelope = json.loads(tx.to_json())
    assert envelope["$selfsign"] is True
    assert "$tx" in envelope and "$sigs" in envelope

    ordinary = TransactionBuilder().namespace("n").contract("c").input("s", StubSigner()).build()
    assert "$selfsign" not in json.loads(ordinary.to_json())


def test_signatures_are_base64():
    tx = onboard_transaction(StubSigner())
    base64.b64decode(tx.sigs["identity"], validate=True)


def _builder(signer=None):
    return (TransactionBuilder().namespace("ns").contract("c")
            .input("a" * 64, signer or StubSigner(), {"x": 1}))


def test_expire_is_written_like_javascript_to_iso_string_and_signed():
    from datetime import datetime, timedelta, timezone

    signer = StubSigner()
    when = datetime(2027, 1, 2, 3, 4, 5, 678901, tzinfo=timezone(timedelta(hours=2)))
    tx = _builder(signer).expire(when).build()
    assert tx.body["$expire"] == "2027-01-02T01:04:05.678Z"
    assert signer.signed == [canonical_bytes(tx.body)]
    assert b'"$expire":"2027-01-02T01:04:05.678Z"' in signer.signed[0]


def test_expire_refuses_a_naive_datetime():
    from datetime import datetime

    with pytest.raises(ValueError, match="timezone-aware"):
        _builder().expire(datetime(2027, 1, 2, 3, 4, 5))


def test_leader_with_territoriality_is_refused_at_build():
    with pytest.raises(ValueError, match="territoriality"):
        _builder().leader().territoriality("node-1").build()
    # The node tests truthiness, so an empty node id is not "set".
    assert _builder().leader().territoriality("").build().body["$leader"] is True
    assert _builder().leader(False).territoriality("node-1").build()


def test_leader_is_signed_and_absent_unless_set():
    assert "$leader" not in _builder().build().body
    signer = StubSigner()
    tx = _builder(signer).leader().build()
    assert tx.body["$leader"] is True
    assert b'"$leader":true' in signer.signed[0]
    assert "$leader" not in _builder().leader(False).build().body


def test_territoriality_is_on_the_envelope_and_not_signed():
    signer = StubSigner()
    tx = _builder(signer).territoriality("node-1").build()
    envelope = tx.envelope()
    assert envelope["$territoriality"] == "node-1"
    assert "$territoriality" not in tx.body
    assert b"territoriality" not in signer.signed[0]
    assert "$territoriality" not in _builder().build().envelope()


@pytest.mark.parametrize("contract", ["", 7, {"id": "x"}, ["x"]])
def test_build_refuses_a_contract_that_is_not_a_non_empty_string(contract):
    signer = StubSigner()
    builder = TransactionBuilder().namespace("n").contract(contract).input("s", signer)
    with pytest.raises(ValueError, match="contract must be a non-empty string"):
        builder.build()
    assert signer.signed == []


@pytest.mark.parametrize("stream", [7, ["x"], {"id": "x"}])
def test_build_refuses_a_stream_that_is_not_a_string(stream):
    signer = StubSigner()

    def builder():
        return TransactionBuilder().namespace("n").contract("c")

    with pytest.raises(ValueError, match=r"\$stream in \$i\['a'\] must be a string"):
        builder().input("a", signer, {"$stream": stream}).build()
    with pytest.raises(ValueError, match=r"\$stream in \$o\['b'\] must be a string"):
        builder().input("a", signer).output("b", {"$stream": stream}).build()
    assert signer.signed == []


def test_build_accepts_string_and_null_streams():
    tx = (
        TransactionBuilder().namespace("n").contract("c")
        .input("a", StubSigner(), {"$stream": "id1"})
        .output("b", {"$stream": "id2"})
        .output("c", {"$stream": None})
        .build()
    )
    assert tx.body["$o"]["c"] == {"$stream": None}
    assert tx.body["$i"]["a"]["$stream"] == "id1" and tx.body["$o"]["b"]["$stream"] == "id2"
