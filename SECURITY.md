# Security policy

vchecklib makes security-relevant statements about credentials. A bug that
makes it report something stronger than what was actually established is a
vulnerability.

## Reporting

Please do not open a public issue for a suspected vulnerability. Use the
repository's private vulnerability reporting ("Report a vulnerability" under
the Security tab). Include the input that triggers the problem if you can
share it, the report you received, and the report you expected.

A dedicated security contact address and response targets will be published
before the first public release.

## What counts as a vulnerability

- A check reported `passed` that should be `failed` or `unknown` — for
  example a forged signature, a tampered claim or an unreferenced disclosure
  that is not detected.
- A claim reported with integrity `verified` that the issuer signature does
  not cover.
- Any way to make `inspect` produce the verdict `accepted`.
- A panic, unbounded memory or CPU use, or stack overflow caused by untrusted
  input within the configured limits.
- Network access, file access or clock reads from the core.
- Credential contents appearing in an error message or in a check `detail`.

## What is not a vulnerability

- `inspect` reporting `inspected` for a credential from an untrusted issuer,
  or for one whose signature could not be checked for lack of a key.
  `inspect` does not evaluate trust; `issuer_trust` is always `not_run`.
  Treating `inspected` as acceptance is an integration error. See the
  [security model](docs/security/security-model.md).
- Anything that requires the caller to supply an attacker's key as a
  `KnownKey`.

## Supported versions

Before 1.0, only the latest release receives fixes.

## Test keys

`test-vectors/keys/` contains private keys so that fixtures can be
regenerated. They are public test material for a fictional issuer. They are
not secrets and must never be configured as trusted keys.
