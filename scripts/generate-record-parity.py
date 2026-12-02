#!/usr/bin/env python3
"""Write the synthetic record-parity input corpus. Standard library only.

Expected outcomes were recorded from the retired Swift engine and are frozen in
Tests/Fixtures/parity/records.expected.json; the Rust engine must reproduce them
exactly, and a changed corpus needs deliberately reviewed expectations.
Every value here is synthetic; never add real credentials.
"""
import base64
import json
import random
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "Tests/Fixtures/parity/records.input.json"

ID = "6F9619FF-8B86-D011-B42D-00C04FC964FF"
LOGIN_ID = "0A0B0C0D-0E0F-4010-8111-121314151617"
REV = "11111111-2222-4333-8444-555555555555"
T0 = "2026-01-02T03:04:05Z"
T1 = "2026-02-03T04:05:06Z"
SEED = "JBSWY3DPEHPK3PXP"
P256 = base64.b64encode(bytes([1] * 32)).decode()
CRED_ID = base64.b64encode(b"synthetic-credential").decode()
HANDLE = base64.b64encode(b"synthetic-user").decode()

cases = []


def add(op, name, value, **extra):
    case = {"id": f"{op}/{len(cases):04d}-{name}", "op": op}
    if isinstance(value, bytes):
        case["inputBase64"] = base64.b64encode(value).decode()
    else:
        case["input"] = value
    case.update(extra)
    cases.append(case)


def summary(category, label="Synthetic", **over):
    row = {"id": ID, "label": label, "category": category, "createdAt": T0, "updatedAt": T1, "revision": REV}
    row.update(over)
    return {k: v for k, v in row.items() if v is not None}


def item(category, fields, version=None, label="Synthetic", tags=None, types=None, metadata=None, **over):
    row = {"summary": summary(category, label, **over), "fields": fields, "tags": tags or []}
    if types:
        row["fieldTypes"] = types
    if metadata:
        row["metadata"] = metadata
    if version is None:
        version = 4 if over.get("storagePolicy") == "localOnly" else 3 if metadata else 2 if types else 1
    if version != "omit":
        row["schemaVersion"] = version
    return row


def add_item(name, row):
    add("item", name, json.dumps(row, ensure_ascii=False))


# Login validation and website parsing.
login = {"username": "synthetic-person", "password": "synthetic-pass", "url": "https://login.example.com/path?x=1"}
add_item("login-valid", item("password", login))
add_item("login-no-url", item("password", {"password": "p"}))
add_item("login-empty-password", item("password", {"password": ""}))
add_item("login-missing-password", item("password", {"username": "u"}))
add_item("login-extra-field", item("password", dict(login, extra="x")))
add_item("login-extra-typed-field", item("password", dict(login, extra="x"), types={"extra": "plaintext"}))
add_item("login-notes", item("password", dict(login, notes="line\nnext")))
for name, password in [("newline", "a\nb"), ("cr", "a\rb"), ("crlf", "a\r\nb"), ("nul", "a\u0000b"),
                       ("tab", "a\tb"), ("unicode", "pässwörd🔑"), ("4096", "p" * 4096), ("4097", "p" * 4097),
                       ("combining-newline", "a\ńb")]:
    add_item(f"login-password-{name}", item("password", {"password": password}))
for name, username in [("control", "a\u0007b"), ("format", "a‎b"), ("256", "u" * 256), ("257", "u" * 257),
                       ("soft-hyphen", "a­b"), ("zwsp", "a​b")]:
    add_item(f"login-username-{name}", item("password", {"password": "p", "username": username}))
for name, label in [("blank", "   "), ("zwsp-only", "​"), ("nbsp-only", " "), ("control", "a\u0001"),
                    ("256", "L" * 256), ("257", "L" * 257), ("emoji", "🔐 Bank"), ("format", "a⁦b"),
                    ("empty", ""), ("line-sep", "a b")]:
    add_item(f"login-label-{name}", item("password", {"password": "p"}, label=label))

websites = ["https://example.com", "http://example.com", "HTTPS://EXAMPLE.COM/a", "ftp://example.com",
            "https://", "https:///path", "https://user@example.com", "https://user:pw@example.com",
            "https://example.com:8443/a?b=c#d", "https://exa mple.com", "https://example.com/a b",
            "https://example.com/é", "https://exämple.com", "https://[::1]/", "https://[::1",
            "https://example.com/%zz", "https://example.com/%41", "example.com", "//example.com",
            "https://example.com\t", "https://exa​mple.com", "https://-.com", "https://a..b",
            "https://example.com:99999", "https://example.com:abc", "https://example.com?q", "https://example.com#",
            "https://example.com/" + "a" * 2020, "https://example.com/" + "a" * 2029, "javascript:alert(1)",
            "https://example.com/\\path", "https://example.com/a|b", "https://ex%41mple.com/", "https:example.com",
            "https://example.com/{x}", "https://example.com/^", "https://example.com/`", "https://a@b@c",
            "https://exam_ple.com", "https://example.com/?a=%", "https://example.com/'\"", "https://1.2.3.4:0/",
            "https://example.com/<x>", "https://example.com/~ok", "https://example.com/;p=1", "https://ex!$&'()*+,;=ample.com"]
for i, url in enumerate(websites):
    add("website", f"url-{i}", url)
    add_item(f"login-url-{i}", item("password", {"password": "p", "url": url}))
    add_item(f"apikey-url-{i}", item("api-key", {"value": "k", "url": url}))

# API keys, notes, cards.
add_item("apikey-valid", item("api-key", {"value": "sk-synthetic", "username": "u", "notes": "n"}))
add_item("apikey-missing", item("api-key", {"username": "u"}))
add_item("note-valid", item("secure-note", {"value": "body"}))
add_item("note-empty-value", item("secure-note", {"value": ""}))
add_item("note-extra", item("secure-note", {"value": "b", "url": "x"}))
card = {"number": "4111111111111111", "expiryMonth": "12", "expiryYear": "2030"}
add_item("card-valid", item("credit-card", dict(card, cardholder="Synthetic Person", securityCode="123")))
for name, change in [("short", {"number": "4" * 11}), ("min", {"number": "4" * 12}), ("max", {"number": "4" * 19}),
                     ("long", {"number": "4" * 20}), ("spaces", {"number": "4111 1111 1111 1111"}),
                     ("arabic-digits", {"number": "٤" * 16}), ("month0", {"expiryMonth": "0"}),
                     ("month13", {"expiryMonth": "13"}), ("month-plus", {"expiryMonth": "+1"}),
                     ("month-padded", {"expiryMonth": "012"}), ("year-short", {"expiryYear": "30"}),
                     ("year1999", {"expiryYear": "1999"}), ("year9999", {"expiryYear": "9999"}),
                     ("cvc2", {"securityCode": "12"}), ("cvc4", {"securityCode": "1234"}), ("cvc5", {"securityCode": "12345"}),
                     ("cvc-alpha", {"securityCode": "12a"}), ("month-huge", {"expiryMonth": "99999999999999999999"})]:
    add_item(f"card-{name}", item("credit-card", dict(card, **change)))

# Wallet material (storage-only).
pw = {"recoveryPhrase": "password", "mnemonicPassphrase": "password", "privateKey": "password"}
add_item("wallet-legacy-value", item("wallet-recovery", {"value": "abandon " * 11 + "about"}))
add_item("wallet-phrase", item("wallet-recovery", {"recoveryPhrase": "synthetic words", "network": "Ethereum"}, types={"recoveryPhrase": "password"}))
add_item("wallet-phrase-untyped", item("wallet-recovery", {"recoveryPhrase": "synthetic words"}))
add_item("wallet-both", item("wallet-recovery", {"recoveryPhrase": "a", "value": "b"}, types={"recoveryPhrase": "password"}))
add_item("wallet-empty", item("wallet-recovery", {"network": "x"}))
add_item("wallet-passphrase-without-phrase", item("wallet-recovery", {"privateKey": "k", "mnemonicPassphrase": "p"}, types={"privateKey": "password", "mnemonicPassphrase": "password"}))
for name, key, fmt in [("opaque", "anything goes", None), ("hex", "0xdeadBEEF", "hex"), ("hex-odd", "abc", "hex"),
                       ("hex-empty", "0x", "hex"), ("hex-bad", "zz", "hex"), ("b58", "3yZe7d", "base58"),
                       ("b58-zero", "0OIl", "base58"), ("jsonbytes32", json.dumps(list(range(32))), "json-bytes"),
                       ("jsonbytes64", json.dumps([255] * 64), "json-bytes"), ("jsonbytes31", json.dumps([1] * 31), "json-bytes"),
                       ("jsonbytes-256", json.dumps([256] + [1] * 31), "json-bytes"), ("jsonbytes-neg", json.dumps([-1] + [1] * 31), "json-bytes"),
                       ("jsonbytes-float", json.dumps([1.5] + [1] * 31), "json-bytes"), ("unknown", "k", "pem")]:
    fields = {"privateKey": key}
    if fmt:
        fields["keyFormat"] = fmt
    add_item(f"wallet-key-{name}", item("wallet-recovery", fields, types={"privateKey": "password"}))
add_item("wallet-format-without-key", item("wallet-recovery", {"value": "w", "keyFormat": "hex"}))
add_item("wallet-network-long", item("wallet-recovery", {"value": "w", "network": "n" * 513}))
add_item("wallet-network-empty", item("wallet-recovery", {"value": "w", "address": ""}))
add_item("wallet-declassify", item("wallet-recovery", {"recoveryPhrase": "w"}, types={"recoveryPhrase": "plaintext"}))

# Passkeys.
passkey = {"credentialID": CRED_ID, "relyingParty": "example.com", "username": "person", "userHandle": HANDLE, "privateKey": P256}
add_item("passkey-valid", item("passkey", passkey, types={"privateKey": "password"}))
add_item("passkey-untyped", item("passkey", passkey))
add_item("passkey-zero-key", item("passkey", dict(passkey, privateKey=base64.b64encode(bytes(32)).decode()), types={"privateKey": "password"}))
add_item("passkey-order-key", item("passkey", dict(passkey, privateKey=base64.b64encode(bytes([255] * 32)).decode()), types={"privateKey": "password"}))
add_item("passkey-short-key", item("passkey", dict(passkey, privateKey=base64.b64encode(bytes([1] * 31)).decode()), types={"privateKey": "password"}))
for name, rp in [("slash", "a/b"), ("colon", "a:b"), ("space", "a b"), ("nbsp", "a b"), ("combining-slash", "a/́b"),
                 ("empty", ""), ("253", "r" * 253), ("254", "r" * 254), ("zwsp", "a​b")]:
    add_item(f"passkey-rp-{name}", item("passkey", dict(passkey, relyingParty=rp), types={"privateKey": "password"}))
add_item("passkey-bad-base64", item("passkey", dict(passkey, userHandle="not base64!"), types={"privateKey": "password"}))
add_item("passkey-unpadded", item("passkey", dict(passkey, userHandle=HANDLE.rstrip("=")), types={"privateKey": "password"}))
add_item("passkey-meta-dates", item("passkey", passkey, types={"privateKey": "password"}, metadata={"passkey.createdAtReferenceSeconds": "700000000.5"}))
add_item("passkey-meta-bad", item("passkey", passkey, types={"privateKey": "password"}, metadata={"passkey.lastUsedAtReferenceSeconds": "soon"}))
add_item("passkey-meta-inf", item("passkey", passkey, types={"privateKey": "password"}, metadata={"passkey.lastUsedAtReferenceSeconds": "inf"}))
add_item("passkey-local", item("passkey", passkey, types={"privateKey": "password"}, storagePolicy="localOnly"))

# One-time passwords and URIs.
add_item("totp-valid", item("totp", {"value": SEED, "issuer": "Example", "account": "person"}))
add_item("totp-linked", item("totp", {"value": SEED}, linkedLoginID=LOGIN_ID))
add_item("login-linked", item("password", {"password": "p"}, linkedLoginID=LOGIN_ID))
for name, fields in [("sha256", {"algorithm": "SHA256", "digits": "8", "period": "60"}), ("bad-algo", {"algorithm": "sha1"}),
                     ("digits7", {"digits": "7"}), ("period0", {"period": "0"}), ("period301", {"period": "301"}),
                     ("digits-plus", {"digits": "+6"}), ("period-space", {"period": " 30"})]:
    add_item(f"totp-{name}", item("totp", dict(fields, value=SEED)))
seeds = [SEED, "jbswy3dpehpk3pxp", "JBSW Y3DP EHPK 3PXP", "JBSWY3DPEHPK3PX", "JBSWY3DPEHPK3PXP====", "GEZDGNBVGY3TQOJQ",
         "GEZDGNBVGY3TQOJQGE======", "GEZDGNBVGY3TQOJQGE=====", "GEZDGNBVGY3TQOJ1", "GEZDGNBVGY3TQOJQGF", "AAAAAAAAAAAAAAAA",
         "A" * 1024, "A" * 1025, "", "ſEZDGNBVGY3TQOJQ", "ıEZDGNBVGY3TQOJQ", "GEZDGNBV=GY3TQOJQ"]
for i, seed in enumerate(seeds):
    add_item(f"totp-seed-{i}", item("totp", {"value": seed}))
uris = ["otpauth://totp/Example:person?secret=JBSWY3DPEHPK3PXP&issuer=Example",
        "otpauth://totp/person?secret=JBSWY3DPEHPK3PXP", "otpauth://totp/Example:person?secret=JBSWY3DPEHPK3PXP&issuer=Other",
        "otpauth://totp/:a:b?secret=JBSWY3DPEHPK3PXP", "otpauth://hotp/x?secret=JBSWY3DPEHPK3PXP",
        "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=8&period=60&algorithm=SHA512",
        "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&secret=JBSWY3DPEHPK3PXP", "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&image=x",
        "otpauth://totp/x?secret=", "otpauth://totp/x?secret", "otpauth://totp/x", "otpauth://user@totp/x?secret=JBSWY3DPEHPK3PXP",
        "otpauth://totp:1/x?secret=JBSWY3DPEHPK3PXP", "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP#f", "OTPAUTH://totp/x?secret=JBSWY3DPEHPK3PXP",
        "otpauth://TOTP/x?secret=JBSWY3DPEHPK3PXP", "otpauth://totp/Ex%20ample:per%3Ason?secret=JBSWY3DPEHPK3PXP",
        "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&issuer=A%26B", "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&issuer=a+b",
        "otpauth://totp/%E2%9C%93?secret=JBSWY3DPEHPK3PXP", "otpauth://totp/✓?secret=JBSWY3DPEHPK3PXP",
        "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&issuer=%07", "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&digits=06",
        "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&", "otpauth://totp/x?&secret=JBSWY3DPEHPK3PXP", "otpauth://totp?secret=JBSWY3DPEHPK3PXP",
        "otpauth://totp/a/b?secret=JBSWY3DPEHPK3PXP", "otpauth:totp/x?secret=JBSWY3DPEHPK3PXP", "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP&issuer=" + "i" * 257,
        "otpauth://totp/x y?secret=JBSWY3DPEHPK3PXP", "otpauth://totp/x?secret=jbsw%20y3dp%20ehpk%203pxp"]
for i, uri in enumerate(uris):
    add("totpURI", f"uri-{i}", uri)
    add_item(f"mfa-uri-{i}", item("secure-note", {"value": "n", "code": uri}, types={"code": "mfa"}))

# Wi-Fi and recovery codes.
for name, fields in [("wpa", {"ssid": "Home", "authentication": "WPA", "password": "synthetic8"}), ("wpa7", {"ssid": "H", "authentication": "WPA", "password": "1234567"}),
                     ("wpa63", {"ssid": "H", "authentication": "WPA", "password": "p" * 63}), ("wpa64-hex", {"ssid": "H", "authentication": "WPA", "password": "a" * 64}),
                     ("wpa64-text", {"ssid": "H", "authentication": "WPA", "password": "z" * 64}), ("wep5", {"ssid": "H", "authentication": "WEP", "password": "abcde"}),
                     ("wep10hex", {"ssid": "H", "authentication": "WEP", "password": "0123456789"}), ("wep10text", {"ssid": "H", "authentication": "WEP", "password": "z123456789"}),
                     ("open", {"ssid": "H", "authentication": "nopass"}), ("open-pass", {"ssid": "H", "authentication": "nopass", "password": "x"}),
                     ("hidden", {"ssid": "H", "authentication": "nopass", "hidden": "true"}), ("hidden-bad", {"ssid": "H", "authentication": "nopass", "hidden": "yes"}),
                     ("ssid32", {"ssid": "s" * 32, "authentication": "nopass"}), ("ssid33", {"ssid": "s" * 33, "authentication": "nopass"}),
                     ("ssid-emoji", {"ssid": "🛜" * 8, "authentication": "nopass"}), ("auth-lower", {"ssid": "H", "authentication": "wpa", "password": "synthetic8"}),
                     ("pw-control", {"ssid": "H", "authentication": "WPA", "password": "synthetic\u00078"})]:
    add_item(f"wifi-{name}", item("wifi", fields))
for name, fields in [("valid", {"value": "AAAA-BBBB", "service": "Example", "state": "available"}), ("used", {"value": "C", "state": "used"}),
                     ("bad-state", {"value": "C", "state": "spent"}), ("blank", {"value": " \n "}), ("long", {"value": "c" * 1025}),
                     ("service-long", {"value": "c", "service": "s" * 257}), ("control", {"value": "a\u0000"})]:
    add_item(f"recovery-{name}", item("recovery-code", fields))

# Unsupported categories, vault passwords and the reserved folder catalog.
add_item("env-key", item("environment-key", {"value": "v"}))
add_item("vault-password", item("vault-password", {"value": "pw", "directory": "/Users/synthetic/Vault", "engine": "cryptomator"}))
add_item("vault-password-relative", item("vault-password", {"value": "pw", "directory": "Vault", "engine": "cryptomator"}))
add_item("vault-password-extra", item("vault-password", {"value": "pw", "directory": "/v", "engine": "cryptomator", "notes": "n"}))
add_item("vault-password-newline", item("vault-password", {"value": "p\nw", "directory": "/v", "engine": "cryptomator"}))
FOLDERS = "00000000-0000-0000-0000-000000000003"
folder = {"id": "AAAAAAAA-BBBB-4CCC-8DDD-EEEEEEEEEEEE", "name": "Work", "symbol": "folder.fill", "color": "purple"}
for name, body, meta in [("catalog", {"version": 1, "folders": [folder]}, {"chain.system": "folders"}),
                         ("catalog-v2", {"version": 2, "folders": []}, {"chain.system": "folders"}),
                         ("catalog-dup", {"version": 1, "folders": [folder, folder]}, {"chain.system": "folders"}),
                         ("catalog-blank-name", {"version": 1, "folders": [dict(folder, name=" ")]}, {"chain.system": "folders"}),
                         ("catalog-extra-meta", {"version": 1, "folders": []}, {"chain.system": "folders", "x": 1}),
                         ("catalog-no-marker", {"version": 1, "folders": []}, None)]:
    add_item(f"folders-{name}", item("secure-note", {"value": json.dumps(body)}, label="Chain folders", metadata=meta, id=FOLDERS))
add_item("folders-system-marker-user-id", item("secure-note", {"value": "x"}, metadata={"chain.system": "folders"}))
add_item("folder-assigned", item("password", {"password": "p"}, metadata={"chain.folderID": folder["id"].lower()}))

# Favorites metadata.
for name, meta in [("true", {"chain.app": {"favorite": True}}), ("false", {"chain.app": {"favorite": False}}),
                   ("absent", {"chain.app": {"color": "red"}}), ("bad-flag", {"chain.app": {"favorite": 1}}),
                   ("bad-app", {"chain.app": "favorite"}), ("none", {"other": True})]:
    add_item(f"favorite-{name}", item("password", {"password": "p"}, metadata=meta))

# Recently Deleted tombstones.
def marker(category="password", deleted="2026-03-01T00:00:00Z", expires="2026-03-31T00:00:00Z", version=1, **extra):
    row = {"version": version, "category": category, "deletedAt": deleted, "expiresAt": expires}
    row.update(extra)
    return row
for name, m, types in [("valid", marker(), {"password": "password"}), ("bad-retention", marker(expires="2026-03-30T00:00:00Z"), {"password": "password"}),
                       ("v2", marker(version=2), {"password": "password"}), ("deleted-category", marker(category="deleted"), {"password": "password"}),
                       ("before-created", marker(deleted="2025-12-01T00:00:00Z", expires="2025-12-31T00:00:00Z"), {"password": "password"}),
                       ("extra-key", marker(note="x"), {"password": "password"}), ("as-note", marker(category="secure-note"), {"password": "password"}),
                       ("totp", marker(category="totp"), None)]:
    fields = {"password": "p"} if m["category"] != "totp" else {"value": SEED}
    add_item(f"trash-{name}", item("deleted", fields, types=types, metadata={"chain.trash": m}))
add_item("trash-no-marker", item("deleted", {"password": "p"}))
add_item("trash-linked", item("deleted", {"value": SEED}, metadata={"chain.trash": marker(category="totp")}, linkedLoginID=LOGIN_ID))
add_item("trash-marker-on-login", item("password", {"password": "p"}, metadata={"chain.trash": marker()}))

# Schema versions, field types and structural bounds.
add_item("schema-omitted", item("password", {"password": "p"}, version="omit"))
for v in [0, 5, -1]:
    add_item(f"schema-{v}", item("password", {"password": "p"}, version=v))
add_item("schema1-with-types", item("password", {"password": "p"}, version=1, types={"password": "password"}))
add_item("schema2-no-types", item("password", {"password": "p"}, version=2))
add_item("schema3-no-meta", item("password", {"password": "p"}, version=3))
add_item("schema2-with-meta", item("password", {"password": "p"}, version=2, types={"password": "password"}, metadata={"a": 1}))
add_item("schema3-with-types", item("password", {"password": "p"}, version=3, types={"password": "password"}, metadata={"a": 1}))
add_item("schema4-icloud", item("password", {"password": "p"}, version=4))
add_item("schema4-local", item("password", {"password": "p"}, storagePolicy="localOnly"))
add_item("schema3-local", item("password", {"password": "p"}, version=3, metadata={"a": 1}, storagePolicy="localOnly"))
add_item("schema1-icloud-explicit", item("password", {"password": "p"}, storagePolicy="iCloud"))
add_item("schema-float", item("password", {"password": "p"}, version=1.0))
add_item("schema-string", item("password", {"password": "p"}, version="1"))
add_item("storage-unknown", item("password", {"password": "p"}, storagePolicy="cloud"))
add_item("updated-before-created", item("password", {"password": "p"}, updatedAt="2025-01-01T00:00:00Z"))
add_item("no-revision", item("password", {"password": "p"}, revision=None))
add_item("bad-revision", item("password", {"password": "p"}, revision="nope"))
add_item("lowercase-id", item("password", {"password": "p"}, id=ID.lower()))
add_item("bad-id", item("password", {"password": "p"}, id="not-a-uuid"))
add_item("unknown-category", item("bitcoin", {"password": "p"}))
for name, stamp in [("fraction", "2026-01-02T03:04:05.5Z"), ("offset", "2026-01-02T05:04:05+02:00"), ("lower-z", "2026-01-02t03:04:05z"),
                    ("no-zone", "2026-01-02T03:04:05"), ("space", "2026-01-02 03:04:05Z"), ("leap", "2026-12-31T23:59:60Z"),
                    ("feb30", "2026-02-30T00:00:00Z"), ("year0", "0000-01-01T00:00:00Z"), ("1969", "1969-12-31T23:59:59Z"),
                    ("compact", "20260102T030405Z"), ("hour24", "2026-01-02T24:00:00Z"), ("offset-min", "2026-01-02T03:04:05+0200"),
                    ("month13", "2026-13-01T00:00:00Z"), ("day32", "2026-01-32T00:00:00Z"), ("day00", "2026-01-00T00:00:00Z"),
                    ("month00", "2026-00-10T00:00:00Z"), ("minute60", "2026-01-02T03:60:00Z"), ("second61", "2026-01-02T03:04:61Z"),
                    ("hour25", "2026-01-02T25:00:00Z"), ("year5", "12026-01-02T03:04:05Z"), ("fraction-long", "2026-01-02T03:04:05.123456789Z"),
                    ("fraction-empty", "2026-01-02T03:04:05.Z"), ("neg-fraction", "1969-12-31T23:59:59.75Z"), ("offset-14", "2026-01-02T03:04:05+14:00"),
                    ("offset-99", "2026-01-02T03:04:05+99:99"), ("utc-z-offset", "2026-01-02T03:04:05-00:00"), ("one-digit", "2026-1-2T3:4:5Z"),
                    ("leap-feb29", "2028-02-29T00:00:00Z"), ("non-leap-feb29", "2027-02-29T00:00:00Z"), ("plus-year", "+2026-01-02T03:04:05Z"),
                    ("trailing-text", "2026-01-02T03:04:05Z%"), ("greedy-seconds-hour-offset", "2026-01-02T03:04:02026-01-02T03:04:05Z5Z"),
                    ("hour-offset", "2026-01-02T03:04:05+02"), ("long-year", "02026-01-02T03:04:05Z")]:
    add_item(f"date-{name}", item("password", {"password": "p"}, createdAt=stamp, updatedAt="2027-01-01T00:00:00Z"))
row = item("password", {"password": "p"})
row["unknown"] = 1
add_item("unknown-top-key", row)
row = item("password", {"password": "p"})
row["summary"]["unknown"] = 1
add_item("unknown-summary-key", row)
row = item("password", {"password": "p"})
del row["tags"]
add_item("missing-tags", row)
for count in [32, 33]:
    fields = {"password": "p"}
    fields.update({f"custom{i}": "v" for i in range(count - 1)})
    add_item(f"fields-{count}", item("secure-note", dict(fields, value="v"), types={k: "plaintext" for k in fields}))
for count in [32, 33]:
    add_item(f"tags-{count}", item("password", {"password": "p"}, tags=[f"t{i}" for i in range(count)]))
for name, tag in [("128", "t" * 128), ("129", "t" * 129), ("empty", ""), ("control", "a\u0085"), ("blank", " ")]:
    add_item(f"tag-{name}", item("password", {"password": "p"}, tags=[tag]))
add_item("tags-duplicate", item("password", {"password": "p"}, tags=["a", "a"]))
for name, key in [("64", "k" * 64), ("65", "k" * 65), ("empty", ""), ("control", "a\u0009"), ("unicode", "ключ"), ("format", "a‍b")]:
    add_item(f"fieldkey-{name}", item("secure-note", {"value": "v", key: "x"}, types={key: "plaintext"} if key else None))
for size in [16384, 16385]:
    add_item(f"value-{size}", item("secure-note", {"value": "v" * size}))
add_item("value-multibyte-limit", item("secure-note", {"value": "é" * 8192}))
add_item("value-multibyte-over", item("secure-note", {"value": "é" * 8192 + "x"}))
add_item("types-not-subset", item("password", {"password": "p"}, types={"username": "plaintext"}))
add_item("types-unknown", item("password", {"password": "p"}, types={"password": "secret"}))
for name, value in [("int", "42"), ("neg", "-7"), ("plus", "+7"), ("decimal", "3.14"), ("trailing-dot", "3."),
                    ("exp", "1e5"), ("space", " 1"), ("arabic", "٤٢"), ("empty", ""), ("dot", ".5")]:
    add_item(f"number-{name}", item("secure-note", {"value": "v", "n": value}, types={"n": "number"}))
add_item("declassify-password", item("password", {"password": "p"}, types={"password": "plaintext"}))
add_item("declassify-card", item("credit-card", card, types={"number": "plaintext"}))
for t in ["mfa", "attachment", "plaintext", "number"]:
    add_item(f"legacy-value-{t}", item("password", {"value": "p", "password": "p"}, types={"value": t}))
add_item("legacy-value-mfa-seed", item("password", {"value": SEED, "password": "p"}, types={"value": "mfa"}))
attachment = json.dumps({"name": "note.txt", "data": base64.b64encode(b"synthetic").decode()})
for name, value in [("valid", attachment), ("slash", json.dumps({"name": "a/b", "data": ""})),
                    ("large", json.dumps({"name": "a", "data": base64.b64encode(bytes(8193)).decode()})),
                    ("max", json.dumps({"name": "a", "data": base64.b64encode(bytes(8192)).decode()})),
                    ("bad-data", json.dumps({"name": "a", "data": "!!"})), ("extra-key", json.dumps({"name": "a", "data": "", "x": 1})),
                    ("not-json", "file")]:
    add_item(f"attachment-{name}", item("secure-note", {"value": "v", "file": value}, types={"file": "attachment"}))
add_item("mfa-seed", item("secure-note", {"value": "v", "code": SEED}, types={"code": "mfa"}))
add_item("mfa-bad", item("secure-note", {"value": "v", "code": "nope"}, types={"code": "mfa"}))

# Metadata values, encoder formatting and bounds.
metas = {"ints": {"a": 1, "b": -0, "c": 9223372036854775807, "d": -9223372036854775808},
         "big-int": {"a": 9223372036854775808}, "floats": {"a": 1.5, "b": -0.25, "c": 1e-7, "d": 1e21, "e": 123456789.123},
         "float-int": {"a": 1.0, "b": 2e3}, "nested": {"a": {"b": [1, "x", None, True, {"c": []}]}},
         "unicode": {"é": "ü", "éx": 1, "B": 2, "a": 3, "a10": 4, "a2": 5, "_": 6, "Z": 7},
         "escapes": {"s": "q\"b\\s/c\u0001\u001f\u007f  é🔐\t\n\r\b\f"},
         "depth8": {"a": {"b": {"c": {"d": {"e": {"f": {"g": 1}}}}}}}, "depth9": {"a": {"b": {"c": {"d": {"e": {"f": {"g": {"h": 1}}}}}}}},
         "array128": {"a": list(range(128))}, "array129": {"a": list(range(129))},
         "keys128": {f"k{i}": i for i in range(128)}, "keys129": {f"k{i}": i for i in range(129)},
         "key-empty": {"": 1}, "key-control": {"a\u0000": 1}, "key128": {"k" * 128: 1}, "key129": {"k" * 129: 1},
         "size-max": {"s": "x" * (16384 - 8)}, "size-over": {"s": "x" * (16384 - 7)}, "size-escape-over": {"s": "\u0001" * 2730},
         "small-float": {"a": 5e-324}, "sort-utf16": {"\uff5e": 1, "\U0001F510": 2, "\u00e9": 3, "z": 4},
         "float-edges": {"a": 0.0001, "b": 0.00001, "c": 4503599627370495.5, "d": -1.25e-5, "e": 0.1, "f": 1e15 + 0.5, "g": 2.5e-4, "h": 123.456e-5, "i": 1e16 + 2.5}, "neg-zero-float": {"a": -0.0}, "tiny": {"a": 1e-300}, "huge": {"a": 1.7976931348623157e308}}
for name, meta in metas.items():
    add_item(f"meta-{name}", item("password", {"password": "p"}, metadata=meta))
add("item", "meta-literal-exp", '{"schemaVersion":3,"summary":' + json.dumps(summary("password")) + ',"fields":{"password":"p"},"tags":[],"metadata":{"a":1E2,"b":1e-2,"c":-1.0e+1,"d":0.0,"e":100000000000000000000}}')
add("item", "meta-nonfinite", '{"schemaVersion":3,"summary":' + json.dumps(summary("password")) + ',"fields":{"password":"p"},"tags":[],"metadata":{"a":1e400}}')
add("item", "meta-escaped-key-dup", '{"schemaVersion":3,"summary":' + json.dumps(summary("password")) + ',"fields":{"password":"p"},"tags":[],"metadata":{"a":1,"\\u0061":2}}')
add("item", "meta-canonical-dup", '{"schemaVersion":3,"summary":' + json.dumps(summary("password")) + ',"fields":{"password":"p"},"tags":[],"metadata":{"é":1,"é":2}}')
add("item", "fields-canonical-dup", '{"schemaVersion":1,"summary":' + json.dumps(summary("secure-note")) + ',"fields":{"value":"v","é":"1","é":"2"},"tags":[]}')
add("item", "duplicate-top", '{"schemaVersion":1,"schemaVersion":1,"summary":' + json.dumps(summary("password")) + ',"fields":{"password":"p"},"tags":[]}')
add("item", "whitespace", ' \n{ "schemaVersion" : 1 , "summary" : ' + json.dumps(summary("password")) + ' , "fields" : { "password" : "p" } , "tags" : [ ] }\r\n')
add("item", "trailing-comma", '{"schemaVersion":1,"summary":' + json.dumps(summary("password")) + ',"fields":{"password":"p"},"tags":[],}')
add("item", "trailing-garbage", '{"schemaVersion":1,"summary":' + json.dumps(summary("password")) + ',"fields":{"password":"p"},"tags":[]} x')
add("item", "lone-surrogate", '{"schemaVersion":1,"summary":' + json.dumps(summary("password")) + ',"fields":{"password":"\\ud800"},"tags":[]}')
add("item", "lone-surrogate-unsupported-first", '{"schemaVersion":-1,"summary":' + json.dumps(summary("password")) + ',"fields":{"password":"\\ud800"},"tags":[]}')
add("item", "lone-surrogate-key", '{"schemaVersion":1,"summary":' + json.dumps(summary("password")) + ',"fields":{"\\ud800":"p"},"tags":[]}')
add("item", "surrogate-pair", '{"schemaVersion":1,"summary":' + json.dumps(summary("password")) + ',"fields":{"password":"\\ud83d\\udd10"},"tags":[]}')
add("item", "raw-control", '{"schemaVersion":1,"summary":' + json.dumps(summary("password")) + ',"fields":{"password":"a\tb"},"tags":[]}')
add("item", "bad-escape", '{"schemaVersion":1,"summary":' + json.dumps(summary("password")) + ',"fields":{"password":"\\x"},"tags":[]}')
add("item", "nul-byte", b'{"schemaVersion":1,"fields":{"password":"a\x00"}}')
add("item", "invalid-utf8", b'{"schemaVersion":1,"summary":{},"fields":{"password":"\xff"},"tags":[]}')
add("item", "bom", b'\xef\xbb\xbf' + json.dumps(item("password", {"password": "p"})).encode())
add("item", "top-array", "[]")
add("item", "empty", "")
deep = "1"
for _ in range(64):
    deep = "[" + deep + "]"
add("item", "depth64", '{"schemaVersion":3,"summary":' + json.dumps(summary("password")) + ',"fields":{"password":"p"},"tags":[],"metadata":{"a":' + deep[1:-1] + '}}')
add("item", "depth65", '{"schemaVersion":3,"summary":' + json.dumps(summary("password")) + ',"fields":{"password":"p"},"tags":[],"metadata":{"a":' + deep + '}}')
add("item", "field-null", '{"schemaVersion":1,"summary":' + json.dumps(summary("password")) + ',"fields":{"password":null},"tags":[]}')
add("item", "field-number", '{"schemaVersion":1,"summary":' + json.dumps(summary("password")) + ',"fields":{"password":1},"tags":[]}')
add("item", "linked-null", '{"schemaVersion":1,"summary":' + json.dumps(dict(summary("password"), linkedLoginID=None)) + ',"fields":{"password":"p"},"tags":[]}')
add("item", "fieldtypes-null", '{"schemaVersion":1,"summary":' + json.dumps(summary("password")) + ',"fields":{"password":"p"},"tags":[],"fieldTypes":null}')
add("item", "escaped-slash", '{"schemaVersion":1,"summary":' + json.dumps(summary("password", label="a\\/b")) + ',"fields":{"password":"\\/"},"tags":[]}')

# Interchange records (CredentialRecord) as used by CLI/owner create/replace.
def record(category, fields, **extra):
    row = {"version": 1, "label": "Synthetic", "category": category, "fields": fields}
    row.update(extra)
    return json.dumps(row, ensure_ascii=False)
add("record", "login", record("password", login))
add("record", "login-v2-types", record("password", login, version=2, fieldTypes={"username": "plaintext"}))
add("record", "login-v1-types", record("password", login, fieldTypes={"username": "plaintext"}))
add("record", "local", record("password", login, version=4, storagePolicy="localOnly"))
add("record", "local-v1", record("password", login, storagePolicy="localOnly"))
add("record", "v3-meta", record("password", login, version=3, metadata={"chain.app": {"favorite": True}}))
add("record", "wallet-phrase-autotype", record("wallet-recovery", {"recoveryPhrase": "w"}, version=2))
add("record", "wallet-phrase-v1-autotype", record("wallet-recovery", {"recoveryPhrase": "w"}))
add("record", "wallet-plain-phrase", record("wallet-recovery", {"recoveryPhrase": "w"}, version=2, fieldTypes={"recoveryPhrase": "plaintext"}))
add("record", "passkey", record("passkey", passkey, version=2))
add("record", "passkey-v1", record("passkey", passkey))
add("record", "no-tags", record("secure-note", {"value": "v"}))
add("record", "tags", record("secure-note", {"value": "v"}, tags=["a", "b"]))
add("record", "unknown-key", record("secure-note", {"value": "v"}, extra=1))
add("record", "no-version", json.dumps({"label": "L", "category": "secure-note", "fields": {"value": "v"}}))
add("record", "deleted", record("deleted", {"value": "v"}))
add("record", "vault-password", record("vault-password", {"value": "v", "directory": "/v", "engine": "cryptomator"}))
add("record", "folder-system", record("secure-note", {"value": "v"}, version=3, metadata={"chain.system": "folders"}))
add("record", "trash-marker", record("password", login, version=3, metadata={"chain.trash": marker()}))
add("record", "totp", record("totp", {"value": SEED, "digits": "8"}))
add("record", "empty-fields", record("secure-note", {}))

# URLComponents parsing probe: hosts, credentials, ports, paths and query items.
extra_urls = ["https://@example.com", "https://:@example.com", "https://example.com:", "https://[zz]/", "https://[::1]:80/a",
              "https://EXAMPLE.com", "https://ex%41mple.com", "https://ex%zzmple.com", "https://ex%C3%A4mple.com", "https://xn--exmple-cua.com",
              "https://example.com\\path", "https://example.com?a=1&b&c=&=d&a=2", "https://example.com/p%2Fq?x=%26%3D+y#f%20",
              "HTTP://Example.COM/A?B=C", "https://example.com/?q=\u00e9&\u00e9=1", "https://exam ple.com", "mailto:a@b", "https://a:b:c@d",
              "https://ex\u00e4mple.com:8080/\u00e9?\u00e9=\u00e9#\u00e9", "https://1.2.3.4", "https://[v1.x]/", "https://host/a?b?c", "https://host/#a#b",
              "otpauth://totp/a%2Fb?secret=X", "otpauth://totp/a/b:c?secret=X", "otpauth://totp//x?secret=X", "otpauth:///x?secret=X",
              "otpauth://totp/x?secret=X&issuer", "otpauth://totp/%?secret=X", "otpauth://totp/a?b=%ZZ", "otpauth://totp/a?b=%E2%9C", "otpauth://tot%70/x?secret=X",
              "custom-scheme+1.0://h/p", "1http://h", "https://h/\u2028", "https://h/\u0000", "https://h/\u007f", "https://h/\u00a0", "https://h:+80/", "https://h:0080/"]
for i, url in enumerate(websites + uris + extra_urls):
    add("url", f"probe-{i}", url)

# Bounded CSV import (Apple, Chrome, Firefox and generic formats).
csvs = [("apple-csv", "Title,URL,Username,Password,Notes,OTPAuth\nExample,https://example.com,person,pw,note,\n"),
        ("apple-csv", "Title,URL,Username,Password,Notes,OTPAuth\r\nExample,https://example.com,person,pw,,otpauth://totp/Example:person?secret=JBSWY3DPEHPK3PXP&issuer=Example\r\n"),
        ("apple-csv", "Title,URL,Username,Password\n\"Quoted, title\",,\"per\"\"son\",\"multi\nline\"\n"),
        ("apple-csv", "Title,URL,Username,Password\nA,ftp://x,u,p\nB,,u,\nC,,u,p,extra\n\nD,,,p\n"),
        ("apple-csv", "﻿Title,URL,Username,Password\nA,,u,p"),
        ("apple-csv", "Title,URL,Username\nA,,u\n"), ("apple-csv", "Title,URL,Username,Password,Bogus\nA,,u,p,x\n"),
        ("apple-csv", "Title,Title,URL,Username,Password\n"), ("apple-csv", "Title,URL,Username,Password\nA,,u,\"p\"x\n"),
        ("apple-csv", "Title,URL,Username,Password\nA,,u,\"unterminated\n"), ("apple-csv", "Title,URL,Username,Password\rA,,u,p\r"),
        ("apple-csv", "Title,URL,Username,Password\nA,,u,a\"b\n"), ("apple-csv", ""),
        ("chrome-csv", "name,url,username,password,note\nSite,https://site.example,me,pw,hello\n"),
        ("chrome-csv", "name,url,username,password\nSite,,me,pw\n"),
        ("firefox-csv", "url,username,password,httpRealm,formActionOrigin,guid,timeCreated,timeLastUsed,timePasswordChanged\nhttps://fx.example/login,me,pw,,,{x},1,2,3\n"),
        ("firefox-csv", "url,username,password\nnot a url,me,pw\n"), ("firefox-csv", "url,username,password\n,me,pw\n"),
        ("generic-csv", "title,password\nOnly,pw\n"), ("generic-csv", "title,password,otpauth\nOnly,pw,otpauth://totp/x?secret=bad\n"),
        ("generic-csv", "title,url,username,password,notes,otpauth\nG,example.com,u,p,n,\n"), ("generic-csv", "Title,Password\nX,p\n")]
for i, (fmt, text) in enumerate(csvs):
    add("csv", f"csv-{i}", text, format=fmt)

# Owner metadata search: candidates and Foundation localizedStandardContains.
search_items = [
    item("password", {"password": "hidden-pass", "username": "Synthetic.Person", "url": "https://login.example.com/hidden-path?token=q", "notes": "hidden-note"}, label="Café Straße", tags=["Shared work", "ﬁnance"]),
    item("api-key", {"value": "sk-hidden", "website": "ex\u00e4mple.org/path"}, label="Ｆｕｌｌ Width", types={"website": "plaintext"}),
    item("api-key", {"value": "sk-hidden", "url": "xn--exmple-cua.com"}, label="Punycode"),
    item("password", {"password": "p", "url": "ftp://files.example.net"}, label="FTP host"),
    item("password", {"password": "p", "username": "secret-user"}, label="Typed username", types={"username": "password"}),
    item("wifi", {"ssid": "HomeNet", "authentication": "nopass"}, label="İstanbul Ağ"),
    item("recovery-code", {"value": "CODE-HIDDEN", "service": "Ørsted", "account": "acct@example.com"}, label="Recovery"),
    item("secure-note", {"value": "note-body"}, label="Résumé ǅ ﬀ", tags=["ⅷ", "Ⅸ"]),
]
search_queries = ["cafe", "CAFÉ", "cafe\u0301", "strasse", "STRASSE", "straße", "finance", "ﬁ", "person", "LOGIN.EXAMPLE", "hidden",
                  "token", "full", "ｆｕｌｌ", "exämple", "example", "files.example", "secret-user", "homenet", "istanbul", "İSTANBUL",
                  "ag", "orsted", "ørsted", "acct@", "code-hidden", "resume", "ǆ", "dz", "ff", "viii", "ⅷ", "ⅸ", "note-body", " ",
                  "", "a\u0000", "q" * 257, "q" * 256, "\u200b", "work", "e"]
for i, row in enumerate(search_items):
    for j, query in enumerate(search_queries):
        add("search", f"search-{i}-{j}", json.dumps(row, ensure_ascii=False), query=query)

search_rng = random.Random(4242)
alphabet = "aAeEiIoOsSkKcCfFtT" + "\u00e9\u00c9\u00df\u1e9e\u0130\u0131\u00f8\u00d8\ufb01\ufb00\ufb03\u01c5\u01c6\u03a3\u03c3\u03c2\u0390\u1f88\u0587\u212a\u00b5\u0301\u0308\u0327 .-@"
search_items.append(item("secure-note", {"value": "v"}, label="".join(search_rng.choice(alphabet) for _ in range(40)),
                         tags=["".join(search_rng.choice(alphabet) for _ in range(20)) for _ in range(3)]))
for i in range(400):
    row = search_rng.choice(search_items)
    candidate = row["summary"]["label"] if search_rng.random() < 0.5 else (row["tags"] or [row["summary"]["label"]])[0]
    start = search_rng.randrange(len(candidate))
    query = candidate[start:start + search_rng.randint(1, 6)]
    if search_rng.random() < 0.5:
        query = "".join(c.swapcase() if search_rng.random() < 0.5 else c for c in query)
    if search_rng.random() < 0.3:
        query += search_rng.choice(alphabet)
    add("search", f"search-random-{i}", json.dumps(row, ensure_ascii=False), query=query)

# In-memory values mutated after decoding (not revalidated by Swift helpers).
value_seeds = [item("password", {"password": "p", "username": "synthetic-user"}),
               item("deleted", {"password": "p"}, types={"password": "password"}, metadata={"chain.trash": marker()}),
               item("secure-note", {"value": json.dumps({"version": 1, "folders": [folder]})}, label="Chain folders", metadata={"chain.system": "folders"}, id=FOLDERS),
               item("totp", {"value": SEED}, label="synthetic otp")]
for i, row in enumerate(value_seeds):
    for mutation in ["types", "metadata", "linked", "dates", "conceal"]:
        add("value", f"value-{i}-{mutation}", json.dumps(row), mutation=mutation)

# Deterministic mutation corpus: structured edits of valid seeds, so Swift and
# Rust are compared on inputs nobody wrote by hand.
import random
rng = random.Random(20261111)
def loads(text):
    try:
        return json.loads(text)
    except ValueError:
        return None
seeds = [v for v in (loads(c["input"]) for c in cases if c["op"] == "item" and "input" in c) if isinstance(v, dict)]
pieces = ["", " ", "\u200b", "\u00ad", "\u0000", "\n", "\r\n", "e\u0301", "\u00e9", "\U0001F510", "\u212a", "/", ":", "%", "=", "0x",
          "otpauth://totp/x?secret=JBSWY3DPEHPK3PXP", "JBSWY3DPEHPK3PXP", "https://example.com", "2026-01-02T03:04:05Z", "-1", "1.5", "true", "\u2028"]
def mutate(value, depth=0):
    choice = rng.random()
    if isinstance(value, dict):
        value = dict(value)
        if value and choice < 0.25:
            del value[rng.choice(list(value))]
        elif choice < 0.4:
            value[rng.choice(["x", "notes", "url", "value", "password", "hidden", "state", "favorite", "chain.app", "chain.system", "chain.trash", "\u00e9"])] = rng.choice(pieces)
        if value:
            key = rng.choice(list(value))
            value[key] = mutate(value[key], depth + 1)
        return value
    if isinstance(value, list):
        value = list(value)
        if choice < 0.3:
            value.append(rng.choice(pieces))
        elif value and choice < 0.5:
            value.pop(rng.randrange(len(value)))
        return value
    if isinstance(value, str):
        if choice < 0.35:
            i = rng.randrange(len(value) + 1)
            return value[:i] + rng.choice(pieces) + value[i:]
        if choice < 0.5:
            return rng.choice(pieces)
        if choice < 0.6:
            return value.upper()
        if choice < 0.7 and value:
            return value * rng.randint(2, 300)
        return value
    if isinstance(value, bool):
        return not value
    if isinstance(value, (int, float)):
        return rng.choice([0, 1, 2, 3, 4, 5, -1, 1.0, 2.5, 1e300, value])
    return rng.choice(pieces)
for i in range(1500):
    row = rng.choice(seeds)
    for _ in range(rng.randint(1, 3)):
        row = mutate(row)
    text = json.dumps(row, ensure_ascii=rng.random() < 0.5)
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:  # Unpaired surrogates must stay escaped.
        text = json.dumps(row)
    add("item", f"fuzz-{i}", text)

# Opt-in mnemonic validation; existing opaque/legacy fixtures remain unchanged.
phrase = "abandon " * 11 + "about"
for name, value, fmt in [("valid", phrase, "bip39-english"), ("bad-checksum", "abandon " * 11 + "abandon", "bip39-english"),
                         ("uppercase", phrase.upper(), "bip39-english"), ("spaces", " " + phrase, "bip39-english"),
                         ("opaque", " e\u0301 Synthetic\n", "opaque"), ("unknown-format", phrase, "unknown")]:
    add_item("wallet-mnemonic-" + name, item("wallet-recovery", {"recoveryPhrase": value, "phraseFormat": fmt},
             types={"recoveryPhrase": "password", "phraseFormat": "plaintext"}))

# Preserve field-leading BOMs and reject malformed encoded credential text.
for escape in ["%00", "%01", "%09", "%0a", "%0D", "%1f", "%7f"]:
    add("website", "encoded-host-control-" + escape, "https://examp" + escape + "le.invalid")
for value in ["%FF", "%C0%AF", "%ED%A0%80", "%F4%90%80%80", "Sy\u0315nthetic:p%FFerson"]:
    add("totpURI", "invalid-encoded-label", f"otpauth://totp/{value}?secret={SEED}&issuer=Synthetic")
    add("totpURI", "invalid-encoded-issuer", f"otpauth://totp/person?secret={SEED}&issuer={value}")
for value in ["%E2%9C%93", "%zz"]:
    add("totpURI", "valid-encoded-label", f"otpauth://totp/{value}?secret={SEED}")
for name, text in [
    ("bom-fields", "\ufefftitle,password,notes\nSynthetic,\ufeffsynthetic-password,\ufeffsynthetic-notes\n"),
    ("bom-header", "title,\ufeffpassword\nSynthetic,synthetic\n"),
    ("invalid-otp", f"title,password,otpauth\nSynthetic,synthetic,otpauth://totp/%FF?secret={SEED}\n"),
    ("encoded-host-control", "title,password,url\nSynthetic,synthetic,https://examp%00le.invalid\n"),
]:
    add("csv", name, text, format="generic-csv")

OUT.parent.mkdir(parents=True, exist_ok=True)
OUT.write_text(json.dumps({"version": 1, "cases": cases}, indent=1, ensure_ascii=False) + "\n")
print(f"Wrote {len(cases)} synthetic cases to {OUT.relative_to(ROOT)}")
