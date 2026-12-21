"""Regression tests against immutable public, synthetic examples."""

import base64
import json
import subprocess
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

from sigillum_verify import InvalidSeal, verify
from sigillum_verify.format import batch_header, transaction

ROOT = Path(__file__).resolve().parents[1]
SAMPLES = ROOT / "examples"
KEY = (SAMPLES / "sample-public-key.pem").read_bytes()
VALID = (SAMPLES / "valid-transaction.sgseal").read_bytes()
ENV = json.loads(VALID)
HEADER = base64.b64decode(ENV["header"])
TX = base64.b64decode(ENV["transaction"])
APP_ID = json.loads(HEADER)["applicationId"]


def dump(data):
    return json.dumps(data, separators=(",", ":"), ensure_ascii=False).encode()


def b64(data):
    return base64.b64encode(data).decode("ascii")


class FormatTests(unittest.TestCase):
    def reject(self, raw, code, key=KEY):
        with self.assertRaises(InvalidSeal) as caught:
            verify(raw, key)
        self.assertEqual(caught.exception.code, code)

    def test_valid_examples(self):
        for name in ("valid-transaction", "valid-singleton", "valid-last-leaf"):
            with self.subTest(name=name):
                result = verify((SAMPLES / f"{name}.sgseal").read_bytes(), KEY)
                self.assertEqual(result.step_count, 2)
                self.assertEqual(result.application_id, APP_ID)
        self.assertEqual(verify(VALID, KEY).number, 4)

    def test_no_network(self):
        with patch("socket.socket", side_effect=AssertionError("network attempt")):
            self.assertEqual(verify(VALID, KEY).number, 4)

    def test_invalid_examples(self):
        for name, code in {
            "modified-transaction": "proof",
            "missing-step": "proof",
            "invalid-signature": "signature",
            "inconsistent-chain": "chain",
        }.items():
            with self.subTest(name=name):
                self.reject((SAMPLES / f"{name}.sgseal").read_bytes(), code)

    def test_key_selection(self):
        self.reject(
            VALID, "key_mismatch", (SAMPLES / "other-public-key.pem").read_bytes()
        )
        for key in (
            b"",
            b"plain text",
            KEY * 2,
            KEY + b"unexpected suffix",
            KEY.replace(b"PUBLIC", b"CERTIFICATE"),
        ):
            with self.subTest(size=len(key)):
                self.reject(VALID, "key", key)

    def test_envelope_constraints(self):
        self.reject(dump({**ENV, "key": b64(KEY)}), "envelope")
        self.reject(dump({k: v for k, v in ENV.items() if k != "proof"}), "envelope")
        self.reject(dump({**ENV, "format": "sigillum.seal/2"}), "version")
        self.reject(VALID + b"{}", "json")
        self.reject(VALID + b"\xff", "json")
        self.reject(b'{"index":0,' + VALID[1:], "duplicate_field")
        self.reject(b'{"extra":Infinity}', "json")
        self.reject(b"[" * 200 + b"]" * 200, "json")

    def test_canonical_base64(self):
        for field in ("signature", "header", "transaction"):
            for text in ("", True, None, 8, "=", ENV[field] + "\n", ENV[field] + "="):
                with self.subTest(field=field):
                    self.reject(dump({**ENV, field: text}), "base64")

    def test_exact_bytes_are_authenticated(self):
        self.reject(dump({**ENV, "header": b64(HEADER + b" ")}), "signature")
        self.reject(dump({**ENV, "transaction": b64(TX + b"\n")}), "proof")
        # Envelope whitespace is distinct from the original signed bytes.
        self.assertEqual(
            verify(json.dumps(ENV, indent=2).encode(), KEY), verify(VALID, KEY)
        )

    def test_path_and_index(self):
        path = ENV["proof"]
        for bad in (
            [],
            path[1:],
            path[::-1],
            path + [path[0]],
            ["a" * 64] * 21,
            ["0"],
            None,
            [False],
            [None],
            [x.upper() for x in path],
            ["00" * 32] * len(path),
        ):
            with self.subTest(path=bad):
                self.reject(dump({**ENV, "proof": bad}), "proof")
        for bad in (0, 4, 5, -1, 1_000_000, "0", True, 2.0, None):
            with self.subTest(index=bad):
                self.reject(dump({**ENV, "index": bad}), "proof")

    def test_bad_header(self):
        for field, value in [
            ("format", "unknown"),
            ("algorithm", "invalid"),
            ("keyId", "abc"),
            ("count", 0),
            ("count", True),
            ("count", 1_000_001),
            ("root", "unknown"),
            ("previous", False),
            ("inventoryHash", False),
            ("sequence", 0),
            ("institutionId", "00000000-0000-0000-0000-000000000000"),
            ("kind", "disabled"),
            ("sealedAt", "2026-06-31T00:00:00Z"),
            ("slot", "2026-01-01"),
        ]:
            with self.subTest(field=field), self.assertRaises(InvalidSeal):
                batch_header(dump({**json.loads(HEADER), field: value}))

    def test_bad_transaction(self):
        for field, value in [
            ("format", "unknown"),
            ("number", 0),
            ("number", True),
            ("number", 1 << 63),
            ("id", None),
            ("traceId", "abc"),
            ("startedAt", "unknown"),
            ("limited", 0),
            ("steps", []),
            ("applicationId", "00000000-0000-4000-8000-000000000001"),
        ]:
            with self.subTest(field=field), self.assertRaises(InvalidSeal):
                transaction(dump({**json.loads(TX), field: value}), APP_ID)

    def test_bad_links(self):
        for at, field, value in [
            (0, "stepPath", [0]),
            (0, "childStepIds", []),
            (0, "parentStepId", APP_ID),
            (1, "stepId", APP_ID),
            (1, "transactionId", APP_ID),
            (1, "childStepIds", [APP_ID]),
            (1, "parentStepId", None),
            (1, "traceId", APP_ID),
            (1, "startedAt", None),
            (1, "stepPath", [1, 0]),
            (1, "stepPath", [1, 1, 1]),
            (1, "stepPath", [1, True]),
            (1, "stepPath", [1, 1 << 32]),
            (1, "stepPath", [2, 1]),
        ]:
            data = json.loads(TX)
            data["steps"][at][field] = value
            with (
                self.subTest(at=at, field=field, value=value),
                self.assertRaises(InvalidSeal),
            ):
                transaction(dump(data), APP_ID)

    def test_invalid_chain_order(self):
        data = json.loads(TX)
        a, b = data["steps"]
        for invalid in ([b, a], [a, a], [a, b, a], [a], [b]):
            with self.assertRaises(InvalidSeal):
                transaction(dump({**data, "steps": invalid}), APP_ID)

    def test_sibling_order_and_call_gaps(self):
        data = json.loads(TX)
        a, b = data["steps"]
        c = {**b, "stepId": "00000000-0000-7000-8000-000000000001", "stepPath": [1, 3]}
        a["childStepIds"].append(c["stepId"])
        data["steps"].append(c)
        self.assertEqual(transaction(dump(data), APP_ID), data)
        c["stepPath"] = [1, 1]
        with self.assertRaises(InvalidSeal):
            transaction(dump(data), APP_ID)

    def test_cli(self):
        for name, key, expected, why in [
            ("valid-transaction", "sample", 0, None),
            ("invalid-signature", "sample", 1, "signature"),
            ("valid-transaction", "other", 1, "key_mismatch"),
            ("does-not-exist", "sample", 2, "input"),
        ]:
            with self.subTest(name=name, key=key):
                task = subprocess.run(
                    [
                        sys.executable,
                        "-B",
                        "-m",
                        "sigillum_verify",
                        SAMPLES / f"{name}.sgseal",
                        "--key",
                        SAMPLES / f"{key}-public-key.pem",
                        "--json",
                    ],
                    cwd=ROOT,
                    capture_output=True,
                    timeout=15,
                    check=False,
                )
                self.assertEqual(task.returncode, expected)
                self.assertFalse(task.stderr)
                result = json.loads(task.stdout)
                self.assertIs(result["valid"], expected == 0)
                self.assertEqual(result.get("reason"), why)
                self.assertNotIn(b"accepted", task.stdout)


if __name__ == "__main__":
    unittest.main()
