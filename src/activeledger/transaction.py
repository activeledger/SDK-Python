"""Building and signing transactions."""

from __future__ import annotations

import base64
from datetime import datetime, timezone
from typing import Any, Dict, Mapping, Optional

from .canonical import canonical_bytes, canonical_json
from .keys import KeyType, Signer

__all__ = ["Transaction", "TransactionBuilder", "onboard_transaction"]


class Transaction:
    """A signed transaction, ready to submit.

    ``body`` is the ``$tx`` object. ``sigs`` maps a signer label to a base64
    signature over **the canonical bytes of body and nothing else** -- not the
    envelope, not a hash of it, not a length-prefixed form.
    """

    def __init__(
        self,
        body: Dict[str, Any],
        sigs: Dict[str, str],
        self_sign: bool = False,
        territoriality: Optional[str] = None,
    ) -> None:
        self.body = body
        self.sigs = sigs
        self.self_sign = self_sign
        self.territoriality = territoriality

    def envelope(self) -> Dict[str, Any]:
        out: Dict[str, Any] = {"$tx": self.body}
        if self.self_sign:
            out["$selfsign"] = True
        if self.territoriality is not None:
            out["$territoriality"] = self.territoriality
        out["$sigs"] = self.sigs
        return out

    def to_json(self) -> str:
        return canonical_json(self.envelope())

    def signed_bytes(self) -> bytes:
        """The exact bytes that were signed. Useful when debugging a 1220."""
        return canonical_bytes(self.body)


def onboard_transaction(signer: Signer, label: str = "identity") -> Transaction:
    """Build the onboarding transaction for a new identity.

    Two things here are the most common first failure in any port, so they
    happen in one place rather than being left to a caller:

    * ``$selfsign`` is true and ``$sigs`` is keyed by the ``$i`` **label**
      (``"identity"``), not by a stream id. There is no stream yet.
    * ``type`` is always present. The ledger defaults a missing type to
      ``"rsa"`` and then attempts RSA verification against a base64
      post-quantum blob, returning 1220 "Signature Incorrect" with nothing
      said about key types.
    """
    body: Dict[str, Any] = {
        "$namespace": "default",
        "$contract": "onboard",
        "$i": {
            label: {
                "type": signer.key_type.value,
                "publicKey": signer.public_key,
            }
        },
        "$o": {},
    }
    signature = base64.b64encode(signer.sign(canonical_bytes(body))).decode("ascii")
    return Transaction(body, {label: signature}, self_sign=True)


class TransactionBuilder:
    """Builds an ordinary transaction.

    The signature covers ``JSON.stringify($tx)``, so keys are written in
    JavaScript's order: array-index keys first, then insertion order. See
    :func:`activeledger.canonical.canonical_json`.
    """

    def __init__(self) -> None:
        self._namespace: Optional[str] = None
        self._contract: Optional[str] = None
        self._entry: Optional[str] = None
        self._inputs: Dict[str, Any] = {}
        self._outputs: Dict[str, Any] = {}
        self._readonly: Dict[str, str] = {}
        self._signers: Dict[str, Signer] = {}
        self._expire: Optional[str] = None
        self._leader = False
        self._territoriality: Optional[str] = None

    def namespace(self, value: str) -> "TransactionBuilder":
        self._namespace = value
        return self

    def contract(self, value: str) -> "TransactionBuilder":
        self._contract = value
        return self

    def entry(self, value: str) -> "TransactionBuilder":
        self._entry = value
        return self

    def input(
        self,
        stream_id: str,
        signer: Signer,
        payload: Optional[Mapping[str, Any]] = None,
    ) -> "TransactionBuilder":
        """Add an input stream, its signing key, and any payload fields."""
        self._inputs[stream_id] = dict(payload or {})
        self._signers[stream_id] = signer
        return self

    def output(
        self, stream_id: str, payload: Optional[Mapping[str, Any]] = None
    ) -> "TransactionBuilder":
        self._outputs[stream_id] = dict(payload or {})
        return self

    def readonly(self, label: str, stream_id: str) -> "TransactionBuilder":
        """Add a stream to ``$r``, the read-only set.

        The contract receives the named streams and can hand values back with
        ``returnToRemote``, which arrive in :attr:`LedgerResponse.responses`.
        To read a stream without a transaction, a node also serves
        ``POST /a/stream`` (documents by id) and ``GET /a/status``.
        """
        self._readonly[label] = stream_id
        return self

    def expire(self, when: datetime) -> "TransactionBuilder":
        """Set ``$tx.$expire``: nodes refuse the transaction after ``when``.

        Set it on anything you might retry. With ``$expire`` set, sending the
        same signed transaction again is refused with ``Transaction Exists``
        instead of running it twice. ``when`` is written as an ISO 8601 UTC
        string with milliseconds, as JavaScript's ``toISOString`` writes it.
        ``when`` must be timezone-aware; a naive datetime raises ValueError
        rather than being guessed at, since local time read as UTC can put
        the expiry in the past.
        """
        if when.tzinfo is None or when.utcoffset() is None:
            raise ValueError(
                "expire() needs a timezone-aware datetime, for example "
                "datetime.now(timezone.utc) + timedelta(minutes=5); a naive "
                "datetime has no defined instant"
            )
        when = when.astimezone(timezone.utc)
        self._expire = when.strftime("%Y-%m-%dT%H:%M:%S.") + f"{when.microsecond // 1000:03d}Z"
        return self

    def leader(self, value: bool = True) -> "TransactionBuilder":
        """Set ``$tx.$leader``: ask for leader mode. It is part of what is signed."""
        self._leader = value
        return self

    def territoriality(self, node: Optional[str]) -> "TransactionBuilder":
        """Set ``$territoriality``: the node that writes first.

        It sits on the envelope, outside ``$tx``, so it is not signed. A node
        refuses a transaction that has both this and ``$tx.$leader``.
        """
        self._territoriality = node
        return self

    def build(self) -> Transaction:
        if self._namespace is None:
            raise ValueError("namespace is required")
        if self._contract is None:
            raise ValueError("contract is required")
        if not isinstance(self._contract, str) or not self._contract:
            raise ValueError("contract must be a non-empty string")
        for section, streams in (("$i", self._inputs), ("$o", self._outputs)):
            for label, payload in streams.items():
                if "$stream" in payload and not isinstance(payload["$stream"], str):
                    raise ValueError(f"$stream in {section}[{label!r}] must be a string")
        if not self._signers:
            raise ValueError("at least one input with a signing key is required")

        body: Dict[str, Any] = {}
        if self._entry is not None:
            body["$entry"] = self._entry
        body["$namespace"] = self._namespace
        body["$contract"] = self._contract
        body["$i"] = self._inputs
        if self._outputs:
            body["$o"] = self._outputs
        if self._readonly:
            body["$r"] = self._readonly
        if self._expire is not None:
            body["$expire"] = self._expire
        if self._leader:
            body["$leader"] = True
        if self._leader and self._territoriality:
            raise ValueError(
                "$tx.$leader cannot be combined with $territoriality: the node "
                "refuses the pair"
            )

        message = canonical_bytes(body)
        sigs = {
            label: base64.b64encode(signer.sign(message)).decode("ascii")
            for label, signer in self._signers.items()
        }
        return Transaction(body, sigs, self_sign=False, territoriality=self._territoriality)
