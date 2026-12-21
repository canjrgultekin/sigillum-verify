# Sigillum single-transaction verification standard

Version 1 · [Türkçe](verification-standard-tr.md) · [JSON Schema](package-format.schema.json)

A `.sgseal` package carries one transaction, the signed header of its archive batch and a short path of hashes linking the transaction to that header. The verifier authenticates the supplied record under a public key independently trusted for the institution and environment. It runs offline. It needs neither the other transactions in the batch nor the signing key.

## 1. Inputs and trust

Obtain the package and the expected public key through separate channels. The institution supplies the trusted key and the mapping between its fingerprint, institution and environment. Keep historical public keys available for the records they cover. For a specific audit, compare the returned transaction ID, institution ID, environment ID and application ID to the audit request.

The key file contains one PEM `PUBLIC KEY` block. Its contents are DER SubjectPublicKeyInfo for ECDSA on P-256 (secp256r1), with the named curve and uncompressed point. Compute `keyId` as the lowercase hexadecimal SHA-256 digest of that DER encoding. A filename is only a label. A key or certificate supplied by an untrusted sender cannot establish the identity of the signer on its own.

## 2. Encodings

Each JSON document contains one UTF-8 object without a byte-order mark. Reject duplicate property names, non-JSON numbers and trailing non-whitespace. Field names and format constants are case sensitive. A boolean is distinct from an integer. Integer slots use decimal integer tokens. The reference parser limits nesting to 128 levels.

UUIDs use the hyphenated 8-4-4-4-12 form and have a nonzero value. Parse them as identifiers for comparisons. Digests use 64 lowercase hexadecimal characters representing 32 bytes. Timestamps have an explicit offset or `Z`, for example `2026-01-01T12:00:01.1234567+00:00`. Binary fields use standard RFC 4648 Base64 with padding when required. No whitespace is allowed inside the encoded strings. Re-encoding the decoded bytes must produce the same Base64 string.

## 3. Package envelope

The outer object contains exactly six fields.

| Field | Required value |
|---|---|
| `format` | `sigillum.seal/1` |
| `header` | Base64 of the original signed batch header bytes H |
| `signature` | Base64 of a DER ECDSA signature |
| `transaction` | Base64 of the original transaction bytes T |
| `index` | Zero-based leaf position, less than the signed count |
| `proof` | Array of sibling digests ordered from leaf to root, at most 20 |

Retain H and T byte for byte. JSON serialization, whitespace normalization, regenerated timestamps or lexical changes to numbers can change the result. Whitespace between fields of the outer object does not change H or T.

## 4. Signed batch header

| Field | Required value |
|---|---|
| `format` | `sigillum.batch/1` |
| `algorithm` | `ES256` |
| `keyId` | Fingerprint of the trusted public key |
| `institutionId`, `environmentId`, `applicationId` | UUIDs identifying the signed scope |
| `archiveId` | UUID identifying this archive |
| `sequence` | Integer in 1 through 9223372036854775807 |
| `slot`, `sealedAt` | Scheduled period and signing time reported by the signer |
| `count` | Number of leaves, from 1 through 1000000 |
| `root` | Merkle root digest |
| `previous` | Previous header digest, or JSON null |
| `inventoryHash`, `archiveHash` | Digests committed by the archive producer |

Signed extensions are allowed. If present, `kind` is `data`. Optional `institution`, `environment` and `application` are display labels or null. `rawBytes` and `revision` are optional nonnegative integers. Do not discard extensions when checking the signature.

The signature input is the ASCII string `Sigillum.Batch.v1`, one LF byte (`0a`), then all of H. The first two components have the following hexadecimal encoding.

```text
53 69 67 69 6c 6c 75 6d 2e 42 61 74 63 68 2e 76 31 0a
```

Check `keyId` first. Verify ECDSA with SHA-256 over this input, hashing exactly once. The signature is an ASN.1 DER sequence of two integers. The `ES256` label identifies this profile. This file does not use a JWS container. Stop on any failed check.

## 5. Transaction membership

Compute the leaf as SHA-256 of the single byte `00` followed by T. For an internal node, concatenate the single byte `01`, the 32 raw bytes of its left child and the 32 raw bytes of its right child. Hash this 65-byte sequence with SHA-256. Use the binary digest bytes at every level.

Apply the inclusion algorithm in [RFC 9162 section 2.1.3.2](https://www.rfc-editor.org/rfc/rfc9162.html#section-2.1.3.2). The equivalent recursive description below defines sibling placement.

1. At tree size one the leaf is the result. Require an empty remaining path and index zero.
2. Otherwise, split the tree at the largest power of two strictly smaller than its size. Require a final sibling in the path and remove it for this level.
3. When the index is smaller than the split, reconstruct the left subtree using that index and the split as its size. The removed sibling sits on the right.
4. Otherwise, reconstruct the right subtree after subtracting the split from the index and the size. The removed sibling sits on the left.
5. Combine the children in their original order. Require the final root to match the signed `root` exactly.

Reject missing or unused siblings and out-of-range indices. The final leaf of an uneven tree is never duplicated. In the five-leaf examples, index 3 requires three siblings while index 4 requires one.

## 6. Transaction structure

T contains the following fields.

| Field | Meaning |
|---|---|
| `format` | `sigillum.transaction/1` |
| `id`, `traceId` | Transaction and trace UUIDs |
| `applicationId` | Matches the signed application UUID |
| `number` | Transaction number, an integer in 1 through 9223372036854775807 |
| `startedAt` | Transaction start timestamp |
| `limited` | Boolean indicating limited observation at capture |
| `steps` | Nonempty array of original step objects in depth-first preorder |

Every step carries `applicationId`, `transactionId` and `traceId` matching T, a unique `stepId`, a `startedAt` timestamp, a nullable `parentStepId`, a `stepPath` and an ordered `childStepIds` array. Additional original fields are covered by the leaf hash. The verifier checks the links and leaves application-specific payloads opaque.

The first step has a null parent and path `[1]`. Visit each child in the exact order declared by its parent. The next step in the supplied array must be the expected step. A child must identify its parent and extend the parent's path by exactly one integer in 1 through 4294967295. Sibling ordinals increase strictly. Gaps are valid when some calls did not produce linked steps. Every step must be visited exactly once. Reject missing steps, extra steps, repeated IDs or reordered branches. A valid record with `limited=true` retains that flag.

## 7. Scope of a successful result

Success confirms the signature, batch inclusion and internal step relationships of the supplied transaction for the chosen key. `sealedAt` is a signed assertion by the producer. The single-file check does not establish an independent timestamp, online revocation status, the accuracy of captured business data, the completeness of a period or the contents of any current database. Checking entire archives and comparing live records require separate inputs.

The sample public keys and transactions in [examples](../examples/) are synthetic. Keep them separate from institutional trust material. Use the [example outcomes](../README.md#example-outcomes) to compare independent implementations.
