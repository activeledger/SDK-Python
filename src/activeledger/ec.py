"""secp256k1, encoded the way Activeledger stores it.

Kept apart from :mod:`activeledger.pq` because almost nothing is shared.
Post-quantum keys are raw bytes in base64; these are hex with an ``0x``
prefix. Post-quantum signatures are fixed-length raw blobs; these are
variable-length DER. Folding the two together invites the one mistake that
matters here -- reusing a base64 path for a hex key, which produces material
the ledger rejects as 1220 "Signature Incorrect" while saying nothing else.

Needs the ``[ec]`` extra::

    pip install 'activeledger[ec]'

Uses ``cryptography``, which ships prebuilt wheels and signs and verifies
through OpenSSL, as the ledger does.
"""

from __future__ import annotations

import base64
import hashlib
from typing import Optional

from .keys import KeyType

try:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.utils import (
        decode_dss_signature,
        encode_dss_signature,
    )
    from cryptography.hazmat.primitives.hashes import SHA256
    from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

    _AVAILABLE = True
except ImportError:  # pragma: no cover - exercised by test_no_ec_installed
    _AVAILABLE = False


#: SEC1 public key lengths. The ledger accepts both.
PUBLIC_KEY_COMPRESSED_SIZE = 33
PUBLIC_KEY_UNCOMPRESSED_SIZE = 65

#: The private scalar, always this many bytes.
PRIVATE_KEY_SIZE = 32

_MISSING = (
    "secp256k1 support needs the 'ec' extra: pip install 'activeledger[ec]'. "
    "It installs cryptography, which has prebuilt wheels."
)


def _require() -> None:
    if not _AVAILABLE:
        raise ImportError(_MISSING)


#: The group order of secp256k1.
_ORDER = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141


def _encode_point(key: "ec.EllipticCurvePublicKey", compressed: bool) -> bytes:
    return key.public_bytes(
        Encoding.X962,
        PublicFormat.CompressedPoint if compressed else PublicFormat.UncompressedPoint,
    )


def _der_s(signature: bytes) -> int:
    """Pulls S out of a DER signature."""
    index = 2
    index += 2 + signature[index + 1]  # skip R
    length = signature[index + 1]
    return int.from_bytes(signature[index + 2 : index + 2 + length], "big")


def is_high_s(signature: bytes) -> bool:
    """Whether a DER signature's S is in the upper half of the curve order.

    Public because a test that cannot tell the two apart can prove neither
    that this SDK emits only low-S nor that it still accepts high-S from
    elsewhere.
    """
    _require()
    try:
        return _der_s(signature) > _ORDER // 2
    except (IndexError, ValueError):
        return False


def is_high_s_base64(signature: str) -> bool:
    """:func:`is_high_s` for a base64 DER signature."""
    _require()
    try:
        return is_high_s(base64.b64decode(signature))
    except ValueError:
        return False


def _low_s(signature: bytes) -> bytes:
    """Re-encodes a DER signature with S folded into the lower half of the order.

    ``cryptography`` does NOT normalise, and it matters: without this, 4 of
    the 12 published vectors come out high-S and differ from the canonical
    form. Measured, not assumed.

    Low S is not for the ledger, which verifies through OpenSSL and accepts
    either. It is for ``@noble/curves`` -- the reference for the JavaScript
    side -- and for libsecp256k1 and Rust's ``k256``, all of which reject
    high-S by default. A signer emitting high-S roughly half the time fails
    against those roughly half the time, which reads as flakiness rather than
    as a signature format problem.
    """
    r, s = decode_dss_signature(signature)
    return encode_dss_signature(r, _ORDER - s if s > _ORDER // 2 else s)


class Secp256k1KeyPair:
    """A secp256k1 identity."""

    def __init__(
        self,
        verifying: "ec.EllipticCurvePublicKey",
        signing: Optional["ec.EllipticCurvePrivateKey"],
        public_bytes: bytes,
    ) -> None:
        self._verifying = verifying
        self._signing = signing
        self._public_bytes = public_bytes

    # -- construction -----------------------------------------------------

    @classmethod
    def generate(cls, compressed: bool = True) -> "Secp256k1KeyPair":
        """Generates a key pair.

        Compressed by default: 33 bytes rather than 65, and this key is
        written into a transaction and then stored on an identity stream
        permanently. The ledger accepts either form.
        """
        _require()
        signing = ec.generate_private_key(ec.SECP256K1())
        verifying = signing.public_key()

        return cls(
            verifying,
            signing,
            _encode_point(verifying, compressed),
        )

    @classmethod
    def from_seed(cls, seed: bytes, compressed: bool = True) -> "Secp256k1KeyPair":
        """Derives a key pair from a 32-byte seed.

        For secp256k1 the seed IS the private scalar - there is no key
        derivation step - which is why it has to be a valid one. A scalar of
        zero, or one at or above the group order, is refused rather than
        reduced mod n: reducing produces a perfectly functional key belonging
        to a different identity, and nothing downstream ever reports a
        problem.

        The same seed gives the same identity in every Activeledger SDK,
        which is what makes a seed the portable private-key format.

        :raises ValueError: if the seed is the wrong length or not a usable
            scalar
        """
        _require()

        if len(seed) != PRIVATE_KEY_SIZE:
            raise ValueError(
                f"secp256k1 needs a {PRIVATE_KEY_SIZE}-byte seed, got {len(seed)}. It is "
                "refused rather than padded: a padded seed is a different identity, not a "
                "malformed one."
            )

        scalar = int.from_bytes(seed, "big")
        if scalar == 0 or scalar >= _ORDER:
            raise ValueError(
                "seed is not a valid secp256k1 private key - the scalar must be in [1, n-1]"
            )

        signing = ec.derive_private_key(scalar, ec.SECP256K1())
        verifying = signing.public_key()

        pair = cls(
            verifying,
            signing,
            _encode_point(verifying, compressed),
        )
        return pair

    @classmethod
    def from_phrase(
        cls, phrase: str, passphrase: str = "", compressed: bool = True
    ) -> "Secp256k1KeyPair":
        """Derives a key pair from a BIP-39 recovery phrase.

        :raises ValueError: if the phrase is not a valid mnemonic
        """
        from .keys import KeyType
        from .recovery import derive_seed, to_seed

        return cls.from_seed(
            derive_seed(KeyType.SECP256K1, to_seed(phrase, passphrase)), compressed
        )

    @classmethod
    def from_legacy_phrase(cls, phrase: str, compressed: bool = True) -> "Secp256k1KeyPair":
        """Recovers a key pair from a phrase made by ``@activeledger/sdk-bip39``.

        That scheme is SHA256(phrase) used directly as the scalar - no key
        stretching, no domain separation, no passphrase. It exists so an old
        phrase can be recovered, never so a new key can be made with it.

        Deliberately does NOT validate the mnemonic: the original package
        hashed the string as given and never consulted the wordlist, so
        rejecting a phrase here that it accepted would make a recoverable
        identity unrecoverable.
        """
        return cls.from_seed(hashlib.sha256(phrase.encode("utf-8")).digest(), compressed)

    @classmethod
    def from_public_key(cls, public_key: str) -> "Secp256k1KeyPair":
        """A verify-only key pair from a stored public key."""
        _require()
        raw = _decode_hex(public_key, "public")
        _check_public(raw)

        try:
            verifying = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256K1(), raw)
        except ValueError as exc:
            raise ValueError(f"secp256k1 public key is not a point on the curve: {exc}") from exc

        return cls(verifying, None, raw)

    @classmethod
    def from_keys(cls, public_key: str, private_key: str) -> "Secp256k1KeyPair":
        """Restores a signing key pair from stored key material."""
        pair = cls.from_public_key(public_key)

        scalar = _decode_hex(private_key, "private")
        if len(scalar) != PRIVATE_KEY_SIZE:
            raise ValueError(
                f"secp256k1 private key is {len(scalar)} bytes, expected {PRIVATE_KEY_SIZE}"
            )

        value = int.from_bytes(scalar, "big")
        if value == 0 or value >= _ORDER:
            raise ValueError("secp256k1 private key must be a scalar in [1, n-1]")
        signing = ec.derive_private_key(value, ec.SECP256K1())
        # Compare points, not strings: the stored public key may be the
        # compressed or the uncompressed form of the same point.
        if _encode_point(signing.public_key(), True) != _encode_point(pair._verifying, True):
            raise ValueError("secp256k1 private key does not match the public key")
        pair._signing = signing
        return pair

    # -- accessors --------------------------------------------------------

    @property
    def key_type(self) -> KeyType:
        return KeyType.SECP256K1

    @property
    def public_key(self) -> str:
        """The public key, ``0x``-prefixed hex, exactly as the ledger stores it."""
        return "0x" + self._public_bytes.hex()

    @property
    def private_key(self) -> str:
        """The private scalar, ``0x``-prefixed hex, always 32 bytes.

        Left-padded: a value that dropped a leading zero
        byte -- which happens to roughly one key in 400 -- is a different
        scalar to anything that reads it strictly.
        """
        if self._signing is None:
            raise ValueError(
                "This key pair has no private key - it was created for verification only"
            )
        scalar = self._signing.private_numbers().private_value
        return "0x" + scalar.to_bytes(PRIVATE_KEY_SIZE, "big").hex()

    @property
    def can_sign(self) -> bool:
        return self._signing is not None

    # -- signing ----------------------------------------------------------

    def sign(self, message: bytes) -> bytes:
        """Signs, deterministically (RFC 6979) and low-S.

        Deterministic k is about testability, not security: the same key and
        message give the same bytes in every correct implementation, so exact
        expected bytes can be published as cross-language vectors -- and an
        exact comparison is the only kind of test that can catch a low-S
        regression. A verify-round-trip test passes just as happily on a
        high-S signature.
        """
        if self._signing is None:
            raise ValueError(
                "This key pair has no private key - it was created for verification only"
            )

        return _low_s(self._signing.sign(message, ec.ECDSA(SHA256(), deterministic_signing=True)))

    def verify(self, message: bytes, signature: bytes) -> bool:
        """Verifies a signature, accepting HIGH-S as well as low.

        The ledger verifies through OpenSSL, which neither normalises nor
        requires low-S, so roughly half of everything it produces is high-S.
        A verifier that rejected those would fail on about half of all valid
        signatures, and the half that succeeded would make it look like an
        intermittent fault rather than a crypto one.

        ``cryptography`` verifies through OpenSSL too, so it accepts both,
        unlike libsecp256k1 and ``k256``, which reject high-S.

        Returns ``False`` rather than raising for malformed input: a caller
        checking a signature wants a yes or a no, and a signature of the wrong
        shape is a no.
        """
        try:
            self._verifying.verify(signature, message, ec.ECDSA(SHA256()))
        except (InvalidSignature, TypeError, ValueError):
            return False
        return True

    def __repr__(self) -> str:
        """Never prints private key material."""
        half = "public+private" if self.can_sign else "public only"
        return f"Secp256k1KeyPair({half})"


def _decode_hex(value: str, role: str) -> bytes:
    """Decodes an ``0x``-prefixed hex key.

    The prefix is required rather than tolerated: it is part of what the
    ledger stores, and a hex string without it can decode as base64 into
    plausible-looking bytes of the wrong length.
    """
    # Checked explicitly so None reports what it is. Everything else on this
    # path explains itself; letting None fall through to a raw attribute error
    # is the one case that would not, and it is the likeliest one to arrive
    # from a config file or a database column.
    if not isinstance(value, str):
        raise TypeError(
            f"secp256k1 {role} key must be a string, got {type(value).__name__}"
        )

    if not value.startswith("0x"):
        raise ValueError(
            f"secp256k1 {role} key must start with '0x' - that prefix is part of what "
            "the ledger stores, not decoration. Post-quantum keys are base64; these "
            "are not."
        )

    try:
        return bytes.fromhex(value[2:])
    except ValueError as error:
        raise ValueError(f"secp256k1 {role} key is not valid hex") from error


def _check_public(raw: bytes) -> None:
    """Checks the length and that the SEC1 point prefix agrees with it."""
    if len(raw) == PUBLIC_KEY_COMPRESSED_SIZE:
        compressed = True
    elif len(raw) == PUBLIC_KEY_UNCOMPRESSED_SIZE:
        compressed = False
    else:
        raise ValueError(
            f"secp256k1 public key is {len(raw)} bytes, expected "
            f"{PUBLIC_KEY_COMPRESSED_SIZE} (compressed) or "
            f"{PUBLIC_KEY_UNCOMPRESSED_SIZE} (uncompressed)"
        )

    prefix = raw[0]
    ok = prefix in (0x02, 0x03) if compressed else prefix == 0x04
    if not ok:
        raise ValueError(
            f"secp256k1 public key starts with 0x{prefix:02x}, which does not match "
            f"its length of {len(raw)} bytes (expected 0x02/0x03 for "
            f"{PUBLIC_KEY_COMPRESSED_SIZE}, 0x04 for {PUBLIC_KEY_UNCOMPRESSED_SIZE})"
        )
