# Reporting security issues

Use [GitHub private vulnerability reporting](https://github.com/polyphonic/chain/security/advisories/new) or contact a maintainer privately if that form is unavailable. Include the revision, platform, expected permission boundary and what happened with synthetic data. Never attach a real vault, password, recovery code, private signing key or credential-bearing log.

The [threat model](docs/threat-model.md) describes what a grant discloses, the limits of device-local audit records and the protections a signed Mac build requires. A passing fixture or source test does not establish native custody or cross-device recovery.

## Verify a CLI release

Follow [the download verification steps](docs/release-keys.md#verify-a-download) to check the SHA-256 checksum and both the OpenPGP and ML-DSA-87 signatures before installing.
