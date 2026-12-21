# Sigillum Verify

Sigillum Verify checks one sealed transaction using a public key you already trust. It verifies the batch signature, the transaction’s inclusion in that batch and the order of its recorded steps. Every check runs locally. The verifier needs no running Sigillum service, license, database, network connection or private key.

[Verification standard](specification/verification-standard-en.md) · [Türkçe doğrulama standardı](specification/verification-standard-tr.md) · [Package schema](specification/package-format.schema.json)

## Verify the sample

Use Python 3.12 or later with `cryptography` installed. From this directory, run the following command.

```console
python -B -m sigillum_verify examples/valid-transaction.sgseal --key examples/sample-public-key.pem --json
```

A successful result contains `"valid": true`, `"number": 4` and `"step_count": 2`. To see a Turkish summary instead, replace `--json` with `--lang tr`. Use `--lang en` for English. The command prints identifiers and counts without displaying request or response bodies.

```console
python -B -m sigillum_verify examples/modified-transaction.sgseal --key examples/sample-public-key.pem --json
```

The second command returns exit code 1 and the reason `proof`. The changed transaction no longer matches the signed root.

## Prepare an offline workstation

The only direct runtime dependency is `cryptography`. Use the versions approved by the institution. On a connected preparation machine with the same operating system, processor architecture and Python version as the offline workstation, prepare a directory of wheels. Transfer that directory and this project through your institution's approved process. Keep institution data and keys on the offline workstation.

```console
python -m pip download --only-binary=:all: --dest wheels -r requirements.txt
```

On the offline workstation, use an isolated Python environment and install from the transferred wheels.

```console
python -m pip install --no-index --find-links wheels -r requirements.txt
python -B -m unittest discover -s tests -v
```

The package can be run directly from the project directory. If the Python project is installed as a distribution, the equivalent command is `sigillum-verify-ref`.

## Verify an institution record

Obtain the expected public key from the institution’s security or audit team through a separate trusted channel. Confirm its fingerprint and scope. Preserve the original bytes of the transaction file.

```console
python -B -m sigillum_verify transaction.sgseal --key institution-production.pem --json
```

Inspect `institution_id`, `environment_id`, `application_id` and `transaction_id` in a successful result. Match them to the audit request before using the conclusion. If `limited` is true, the original observation was limited. The reported `sealed_at` time is an assertion in the signed header.

The verifier checks only the supplied transaction. It cannot establish that all operations were captured, that current database records match, or that the key was trusted at an independent signing time. For a historical review keep the institution’s records of key validity, changes and incident response alongside the relevant public keys.

## Example outcomes

Every example is synthetic. These files illustrate the single-record format. There is no corresponding institution or production archive.

| File | Public key | Expected result |
|---|---|---|
| `valid-transaction.sgseal` | sample | Valid, fourth leaf of five |
| `valid-last-leaf.sgseal` | sample | Valid, fifth leaf with a shorter path |
| `valid-singleton.sgseal` | sample | Valid, only leaf in the batch |
| `modified-transaction.sgseal` | sample | `proof` — response changed |
| `missing-step.sgseal` | sample | `proof` — one signed step removed |
| `invalid-signature.sgseal` | sample | `signature` — signature changed |
| `inconsistent-chain.sgseal` | sample | `chain` — valid inclusion proof over a record missing a declared child |
| `valid-transaction.sgseal` | other | `key_mismatch` — different trusted key supplied |

The two example keys are `examples/sample-public-key.pem` and `examples/other-public-key.pem`. Neither is an institutional trust source.

## Results and integration

| Exit code | Meaning |
|---|---|
| 0 | All checks passed for the supplied package and key |
| 1 | Verification failed or the format or key is unsupported |
| 2 | Command usage error or input unavailable |

With `--json`, a processed failure returns `valid=false` and a stable `reason` string. `key` identifies an unreadable or unsupported public key format, `key_mismatch` a different fingerprint, `signature` a failed signature check and `proof` a membership failure. `chain` reports inconsistent links. `input` indicates a file or resource problem. Other codes identify invalid structure or encoding. Failures identify the check that could not be completed successfully. They do not assign intent.

```python
from pathlib import Path
from sigillum_verify import InvalidSeal, verify

try:
    result = verify(
        Path("examples/valid-transaction.sgseal").read_bytes(),
        Path("examples/sample-public-key.pem").read_bytes(),
    )
except InvalidSeal as error:
    print(error.code)
else:
    print(result.transaction_id, result.leaf)
```

See [security guidance](SECURITY.md) and [contribution guidance](CONTRIBUTING.md). This reference implementation is distributed under the [Apache License 2.0](LICENSE).
