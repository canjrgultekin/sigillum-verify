# Contributing

Keep the reference verifier small enough for an independent code review. Changes must preserve offline operation, require an explicitly trusted public key and avoid writing input data to disk or logs.

1. Explain the behavior being changed and the expected result.
2. Include synthetic positive and negative cases. Keep private signing keys, credentials and customer data outside the repository.
3. Keep the English and Turkish format documents aligned. Describe any incompatible format change under a new version.
4. Run the tests from the project root.

```console
python -B -m unittest discover -s tests -v
```

Report security-sensitive issues through [the private disclosure route](SECURITY.md).
