# Independent OTP interoperability fixtures

The hash-pinned [PyOTP](https://pyauth.github.io/pyotp/) implementation generates
synthetic provisioning URIs and expected codes independently of Chain. It is a
test-only dependency, excluded from the CLI and shared Swift libraries.

From the repository root:

```sh
python3 -m venv .build/totp-interop-venv
.build/totp-interop-venv/bin/python -m pip install -r Tests/totp-interop/requirements.txt
.build/totp-interop-venv/bin/python -m pip check
.build/totp-interop-venv/bin/python Tests/totp-interop/generate.py --check
```

The pure-Python wheel has no runtime dependencies. Its exact version and SHA-256
are pinned; source distributions are refused. `generate.py` without `--check`
regenerates the committed synthetic JSON. Review any change before accepting it.
No network access is needed after installation and no vault is opened.

Secret scanners may flag the twelve JSON seed entries. They are identical,
deterministically encoded from the public synthetic bytes in `generate.py`.
Regeneration verifies their provenance; no scanner exclusions are enabled.

Swift tests consume all 12 SHA1/SHA256/SHA512 × six/eight-digit × 30/60-second
profiles and 84 expected codes, including period boundaries and future dates.
They exercise manual seed construction, URI import, stored-profile reconstruction
and local QR decoding through Apple ImageIO/Vision. Existing RFC 6238 vector tests
remain independent coverage.

This verifies standard code/provisioning interoperability with PyOTP, not a
compatibility promise for every authenticator app. Some apps support only a subset
of profiles. No HOTP, proprietary push MFA, seed synchronization or live account
enrollment is tested or enabled here.
