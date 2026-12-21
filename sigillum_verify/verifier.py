"""Verify a single Sigillum transaction without a network or a private key."""

from __future__ import annotations

import base64
from dataclasses import dataclass
from hashlib import sha256

from cryptography.exceptions import InvalidSignature, UnsupportedAlgorithm
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from .format import InvalidSeal, batch_header, binary, envelope, require, transaction


@dataclass(frozen=True)
class Verified:
    key_id: str
    institution_id: str
    environment_id: str
    application_id: str
    archive_id: str
    transaction_id: str
    number: int
    step_count: int
    limited: bool
    sealed_at: str
    leaf: str


def _trusted_key(pem: bytes) -> ec.EllipticCurvePublicKey:
    lines = pem.strip().splitlines()
    require(
        len(lines) > 2
        and lines[0] == b"-----BEGIN PUBLIC KEY-----"
        and lines[-1] == b"-----END PUBLIC KEY-----",
        "key",
    )
    try:
        der = base64.b64decode(b"".join(lines[1:-1]), validate=True)
        key = serialization.load_der_public_key(der)
    except (ValueError, UnsupportedAlgorithm) as exc:
        raise InvalidSeal("key") from exc
    require(
        isinstance(key, ec.EllipticCurvePublicKey)
        and isinstance(key.curve, ec.SECP256R1),
        "key",
    )
    require(_spki(key) == der, "key")
    return key


def _spki(key: ec.EllipticCurvePublicKey) -> bytes:
    return key.public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )


def _inclusion(leaf: bytes, index: int, count: int, path: list[str]) -> bytes:
    # RFC 9162 section 2.1.3.2, using the actual final index of each level.
    # A short right subtree skips parents that have no sibling at that level.
    require(0 <= index < count, "proof")
    last = count - 1
    current = leaf
    for hex_sibling in path:
        require(last > 0, "proof")
        sibling = bytes.fromhex(hex_sibling)
        if (index & 1) or index == last:
            current = sha256(b"\x01" + sibling + current).digest()
            while index and not (index & 1):
                index >>= 1
                last >>= 1
        else:
            current = sha256(b"\x01" + current + sibling).digest()
        index >>= 1
        last >>= 1
    require(last == 0, "proof")
    return current


def verify(package: bytes, public_key_pem: bytes) -> Verified:
    """Check a v1 package using an independently trusted SPKI PEM.

    Raise InvalidSeal with a stable code on malformed or unverifiable input.
    Return signed identifiers and counts only after every check succeeds.
    """
    obj = envelope(package)
    raw_header = binary(obj["header"])
    header = batch_header(raw_header)
    key = _trusted_key(public_key_pem)
    key_id = sha256(_spki(key)).hexdigest()
    require(header["keyId"] == key_id, "key_mismatch")
    try:
        key.verify(
            binary(obj["signature"]),
            b"Sigillum.Batch.v1\n" + raw_header,
            ec.ECDSA(hashes.SHA256()),
        )
    except InvalidSignature as exc:
        raise InvalidSeal("signature") from exc

    raw_tx = binary(obj["transaction"])
    digest = sha256(b"\x00")
    digest.update(raw_tx)
    leaf = digest.digest()
    root = _inclusion(leaf, obj["index"], header["count"], obj["proof"])
    require(root.hex() == header["root"], "proof")
    tx = transaction(raw_tx, header["applicationId"])
    return Verified(
        key_id=key_id,
        institution_id=header["institutionId"],
        environment_id=header["environmentId"],
        application_id=header["applicationId"],
        archive_id=header["archiveId"],
        transaction_id=tx["id"],
        number=tx["number"],
        step_count=len(tx["steps"]),
        limited=tx["limited"],
        sealed_at=header["sealedAt"],
        leaf=leaf.hex(),
    )
