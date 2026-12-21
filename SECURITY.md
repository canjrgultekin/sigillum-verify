# Security

## Trust the key independently

Use a PEM public key obtained from the institution’s approved key custodian. Check the institution, environment and transaction identifiers against the request. A package and a replacement public key from a common untrusted source can agree with each other. The verifier deliberately has no trust-on-first-use mode and never selects keys from a package.

The program reads the two selected files locally. A single-transaction package can contain full transaction content, headers, database observations and exception details. Limit access to authorized people, protect the files and use synthetic examples for support. The command suppresses payloads but the returned identifiers can still be sensitive.

## Supported scope

Version 1.0.0 checks the `sigillum.seal/1` single-transaction profile. The verifier performs no network queries, revocation lookups or independent timestamp validation. Retain the relevant historical keys and the institution's trust decisions. If a signing key may have been compromised, follow your incident procedure before relying on historical results.

Run the verifier on an institution-approved workstation. It processes one package in memory. Apply your normal resource controls to unusually large or unexpected inputs.

## Report a security issue

Please contact Sigillum privately at [info@sigillum.cloud](mailto:info@sigillum.cloud) with the affected version, platform, a concise description, and steps using synthetic inputs. Do not attach customer records, private keys, credentials or infrastructure details. Coordinate disclosure with the maintainer before publishing sensitive details.
