# Contributing

## Before sending a change

```console
$ scripts/check.sh
```

This runs formatting, Clippy with warnings denied, the feature matrix, all
tests, the documentation build and the dependency policy gate. For changes
that touch the FFI or Swift code, also run:

```console
$ scripts/build-xcframework.sh --macos && (cd packages/swift && swift test)
```

## Rules of the house

- **Never overstate.** If a property was not established, the check is
  `unknown` or `not_run`, never `passed`.
- **Behaviour changes come with fixtures.** Add a file under
  `test-vectors/fixtures` or `test-vectors/invalid` through
  `tools/generate_fixtures.py`, and a manifest entry. Negative cases matter
  more than positive ones.
- **Reason codes are append-only.** Add a code; never rename or repurpose
  one. Update `docs/reference/reason-codes.md` and regenerate
  `reason-codes.txt` and the Swift constants.
- **No new dependency without a decision record** in
  `docs/design/decisions.md`, and none that the
  [dependency policy](docs/dependencies/policy.md) forbids.
- **No I/O, clock or randomness in `vchecklib-core`.**
- **No credential contents in errors or check details.**
- Update the [coverage matrix](docs/standards/coverage.md) when support
  changes, and `CHANGELOG.md` for anything a user can observe.
