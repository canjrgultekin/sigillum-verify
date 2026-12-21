"""Strict readers for the two signed structures and the transport envelope."""

from __future__ import annotations

import base64
import binascii
import json
import re
from datetime import datetime
from decimal import Decimal
from uuid import UUID

HEX = re.compile(r"[a-f0-9]{64}")
TIME = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"
    r"(?:\.[0-9]{1,16})?(?:Z|[+-](?:(?:0[0-9]|1[0-3]):[0-5][0-9]|14:00))"
)
LONG_MAX = (1 << 63) - 1
MAX_COUNT = 1_000_000


class InvalidSeal(ValueError):
    """A stable reason code safe to print without exposing the input."""

    def __init__(self, code: str):
        self.code = code
        super().__init__(code)


def require(ok: bool, code: str) -> None:
    if not ok:
        raise InvalidSeal(code)


def _distinct(pairs: list[tuple]) -> dict:
    obj = {}
    for key, value in pairs:
        require(key not in obj, "duplicate_field")
        obj[key] = value
    return obj


def _constant(_: str) -> None:
    raise InvalidSeal("json")


def _check_depth(obj: dict, limit: int = 128) -> None:
    stack = [(obj, 1)]
    while stack:
        node, level = stack.pop()
        require(level <= limit, "json")
        children = node.values() if isinstance(node, dict) else node
        for child in children:
            if isinstance(child, (dict, list)):
                stack.append((child, level + 1))


def decode(raw: bytes) -> dict:
    try:
        value = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=_distinct,
            parse_float=Decimal,
            parse_constant=_constant,
        )
    except InvalidSeal:
        raise
    except (ValueError, ArithmeticError, RecursionError) as exc:
        raise InvalidSeal("json") from exc
    require(isinstance(value, dict), "json")
    _check_depth(value)
    return value


def binary(value: object) -> bytes:
    require(isinstance(value, str) and len(value) > 0, "base64")
    try:
        decoded = base64.b64decode(value, validate=True)
    except (ValueError, binascii.Error) as exc:
        raise InvalidSeal("base64") from exc
    require(base64.b64encode(decoded).decode("ascii") == value, "base64")
    return decoded


def digest(value: object) -> bool:
    return isinstance(value, str) and bool(HEX.fullmatch(value))


def positive(value: object, limit: int = LONG_MAX) -> bool:
    return type(value) is int and 1 <= value <= limit


def identifier(value: object) -> str:
    require(isinstance(value, str) and len(value) == 36, "uuid")
    try:
        parsed = UUID(value)
    except ValueError as exc:
        raise InvalidSeal("uuid") from exc
    require(parsed.int != 0 and str(parsed) == value.lower(), "uuid")
    return str(parsed)


def instant(value: object) -> None:
    require(isinstance(value, str) and bool(TIME.fullmatch(value)), "time")
    try:
        datetime.fromisoformat(value)
    except ValueError as exc:
        raise InvalidSeal("time") from exc


def envelope(raw: bytes) -> dict:
    item = decode(raw)
    require(
        set(item) == {"format", "header", "signature", "transaction", "index", "proof"},
        "envelope",
    )
    require(item["format"] == "sigillum.seal/1", "version")
    require(type(item["index"]) is int and 0 <= item["index"] < MAX_COUNT, "proof")
    path = item["proof"]
    require(
        isinstance(path, list) and len(path) <= 20 and all(map(digest, path)), "proof"
    )
    return item


def batch_header(raw: bytes) -> dict:
    header = decode(raw)
    require(header.get("format") == "sigillum.batch/1", "version")
    require(
        header.get("algorithm") == "ES256" and header.get("kind", "data") == "data",
        "header",
    )
    require(
        positive(header.get("sequence")) and positive(header.get("count"), MAX_COUNT),
        "header",
    )
    for name in ("institutionId", "environmentId", "applicationId", "archiveId"):
        identifier(header.get(name))
    for name in ("slot", "sealedAt"):
        instant(header.get(name))
    for name in ("root", "keyId", "archiveHash", "inventoryHash"):
        require(digest(header.get(name)), "header")
    require(
        "previous" in header
        and (header["previous"] is None or digest(header["previous"])),
        "header",
    )
    for name in ("institution", "environment", "application"):
        require(header.get(name) is None or isinstance(header[name], str), "header")
    for name in ("revision", "rawBytes"):
        value = header.get(name, 0)
        require(type(value) is int and 0 <= value <= LONG_MAX, "header")
    return header


def transaction(raw: bytes, application_id: str) -> dict:
    tx = decode(raw)
    require(tx.get("format") == "sigillum.transaction/1", "version")
    require(
        positive(tx.get("number")) and type(tx.get("limited")) is bool, "transaction"
    )
    instant(tx.get("startedAt"))
    ids = ("applicationId", "traceId", "id")
    expected_ids = tuple(identifier(tx.get(name)) for name in ids)
    require(expected_ids[0] == identifier(application_id), "application")
    steps = tx.get("steps")
    require(isinstance(steps, list) and bool(steps), "chain")

    # Consume the signed preorder literally. Never repair an unordered chain by
    # sorting. Outgoing calls without a linked step may leave gaps in stepPath.
    pending = [(None, None, [])]
    seen = set()
    last_ordinal = {}
    for row in steps:
        require(bool(pending) and isinstance(row, dict), "chain")
        wanted, parent, prefix = pending.pop()
        actual = tuple(
            identifier(row.get(name))
            for name in ("applicationId", "traceId", "transactionId")
        )
        require(actual == expected_ids, "chain")
        instant(row.get("startedAt"))
        key = identifier(row.get("stepId"))
        require(key not in seen and (wanted is None or key == wanted), "chain")
        seen.add(key)
        require("parentStepId" in row, "chain")
        owner = row["parentStepId"]
        require((None if owner is None else identifier(owner)) == parent, "chain")
        path = row.get("stepPath")
        require(isinstance(path, list) and len(path) == len(prefix) + 1, "chain")
        require(
            path[:-1] == prefix and all(positive(n, 0xFFFFFFFF) for n in path), "chain"
        )
        if parent is None:
            require(path == [1], "chain")
        else:
            require(path[-1] > last_ordinal.get(parent, 0), "chain")
            last_ordinal[parent] = path[-1]
        children = row.get("childStepIds")
        require(
            isinstance(children, list)
            and len(children) + len(pending) <= len(steps) - len(seen),
            "chain",
        )
        pending.extend((identifier(child), key, path) for child in reversed(children))
    require(not pending, "chain")
    return tx
