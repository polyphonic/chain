#!/usr/bin/env python3
"""Write the synthetic authorization/session/audit parity corpus (stdlib only).

Expected outcomes were recorded from the retired Swift engine and are frozen in
authz.expected.json; a changed corpus needs deliberately reviewed expectations.
All values are synthetic.
"""
import json
import random
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "Tests/Fixtures/parity/authz.input.json"
rng = random.Random(1150)
cases = []
ITEM = "6F9619FF-8B86-D011-B42D-00C04FC964FF"
ITEM2 = "0A0B0C0D-0E0F-4010-8111-121314151617"
FOLDERS = "00000000-0000-0000-0000-000000000003"
T = 1_767_323_045  # 2026-01-02T03:04:05Z


def iso(t):
    import datetime
    return datetime.datetime.fromtimestamp(t, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def add(op, name, **body):
    cases.append({"id": f"{op}/{len(cases):04d}-{name}", "op": op, **body})


def grant(gid=0, version=None, agent="synthetic-agent", audience=None, lifetime=None, approval=None, items=(ITEM,),
          fields=("username",), expires=T + 3600, issued=T, key=None, **extra):
    row = {"id": f"{gid:08X}-0000-4000-8000-000000000000", "agent": agent, "itemIDs": list(items), "fields": list(fields)}
    for k, v in [("version", version), ("audience", audience), ("lifetime", lifetime), ("approval", approval)]:
        if v is not None:
            row[k] = v
    if expires is not None:
        row["expiresAt"] = iso(expires)
    if issued is not None:
        row[key or ("authorizedAt" if version == 2 else "issuedAt")] = iso(issued)
    row.update(extra)
    return row


times = [T - 1, T, T + 1800, T + 3599, T + 3600, T + 86_400, T + 31_536_001]
agents = ["synthetic-agent", "other-agent", "*", "", "bad agent", "a" * 64, "a" * 65, ".dot", "Synthetic-Agent"]
grants = [
    ("v1", grant()), ("v1-explicit", grant(version=1)), ("v2-any", grant(1, 2, "*", "anyAgent", "temporary", "onUse")),
    ("v2-any-named", grant(2, 2, "synthetic-agent", "anyAgent")), ("v1-any", grant(3, 1, "*", "anyAgent")),
    ("v2-extended", grant(4, 2, lifetime="extended", expires=T + 31_536_000)), ("v2-extended-long", grant(5, 2, lifetime="extended", expires=T + 31_536_001)),
    ("v1-day", grant(6, expires=T + 86_400)), ("v1-day-plus", grant(7, expires=T + 86_401)),
    ("until-revoked", grant(8, 2, lifetime="untilRevoked", expires=None)), ("until-revoked-expiry", grant(9, 2, lifetime="untilRevoked")),
    ("v1-until-revoked", grant(10, 1, lifetime="untilRevoked", expires=None)), ("no-issued", grant(11, issued=None)),
    ("v2-issued-key", grant(12, 2, key="issuedAt")), ("v1-authorized-key", grant(13, 1, key="authorizedAt")),
    ("v3", grant(14, 3)), ("v0", grant(15, 0)), ("expiry-before-issue", grant(16, expires=T - 10)),
    ("issued-future", grant(17, issued=T + 100, expires=T + 200)), ("no-items", grant(18, items=())),
    ("dup-items", grant(19, items=(ITEM, ITEM))), ("lower-item", grant(20, items=(ITEM.lower(),))),
    ("items-100", grant(21, items=[f"{i:08X}-0000-4000-8000-00000000AAAA" for i in range(100)])),
    ("items-101", grant(22, items=[f"{i:08X}-0000-4000-8000-00000000AAAA" for i in range(101)])),
    ("fields-32", grant(23, fields=[f"f{i}" for i in range(32)])), ("fields-33", grant(24, fields=[f"f{i}" for i in range(33)])),
    ("field-star", grant(25, fields=("*",))), ("field-empty", grant(26, fields=("",))), ("field-64", grant(27, fields=("f" * 64,))),
    ("field-65", grant(28, fields=("f" * 65,))), ("field-control", grant(29, fields=("a\u0007",))), ("field-format", grant(30, fields=("a‎",))),
    ("field-unicode-order", grant(31, fields=("é", "z", "éx", "B", "a"))), ("field-canonical-dup", grant(32, fields=("é", "é"))),
    ("no-fields", grant(33, fields=())), ("bad-agent", grant(34, agent="bad agent")), ("star-exact", grant(35, agent="*")),
    ("unknown-key", grant(36, note="x")), ("bad-audience", grant(37, 2, audience="everyone")), ("bad-approval", grant(38, 2, approval="never")),
    ("onuse-v1", grant(39, 1, approval="onUse")), ("fraction", grant(40, issued=None, issuedAt="2026-01-02T03:04:05.750Z")),
    ("null-expiry", grant(41, expires=None, expiresAt=None)), ("bad-id", dict(grant(42), id="nope")),
    ("multi", grant(43, items=(ITEM, ITEM2), fields=("username", "password", "url"))), ("folder-item", grant(44, items=(FOLDERS,))),
]
for name, row in grants:
    add("grant", name, input=json.dumps(row, ensure_ascii=False), times=times, agents=agents)

# Memberwise creation (host-supplied identity and time).
for i, (audience, agent, lifetime, approval, ttl) in enumerate([
        ("exact", "synthetic-agent", "temporary", "automatic", 3600), ("exact", None, "temporary", "automatic", 3600),
        ("anyAgent", None, "temporary", "onUse", 60), ("anyAgent", "synthetic-agent", "temporary", "automatic", 60),
        ("exact", "synthetic-agent", "temporary", "automatic", 86_401), ("exact", "synthetic-agent", "extended", "automatic", 31_536_000),
        ("exact", "synthetic-agent", "untilRevoked", "onUse", None), ("exact", "synthetic-agent", "untilRevoked", "onUse", 60),
        ("exact", "x y", "temporary", "automatic", 60), ("exact", "synthetic-agent", "temporary", "automatic", 0),
        ("exact", "synthetic-agent", "temporary", "automatic", -5)]):
    add("grantNew", f"new-{i}", audience=audience, agent=agent, lifetime=lifetime, approval=approval,
        itemIDs=[ITEM, ITEM], fields=["username", "username", "url"], ttl=ttl)
add("grantNew", "new-no-fields", audience="exact", agent="synthetic-agent", lifetime="temporary", approval="automatic", itemIDs=[ITEM], fields=[], ttl=60)
add("grantNew", "new-no-items", audience="exact", agent="synthetic-agent", lifetime="temporary", approval="automatic", itemIDs=[], fields=["u"], ttl=60)

# Policy over grant sets: permitted, visible, read selection, disclosure and revocation plans.
pool = [row for _, row in grants]
summaries = [{"id": ITEM, "category": "password"}, {"id": ITEM2, "category": "credit-card"}, {"id": FOLDERS, "category": "secure-note"},
             {"id": "AAAAAAAA-0000-4000-8000-000000000001", "category": "api-key"}]
for i in range(260):
    chosen = rng.sample(pool, rng.randint(0, 6))
    valid_rows = []
    for row in chosen:
        # Only rows Swift can decode enter a grant set.
        valid_rows.append(row)
    add("policy", f"set-{i}", grants=[json.dumps(r, ensure_ascii=False) for r in valid_rows],
        agent=rng.choice(agents[:3] + ["bad agent"]), time=rng.choice(times) + rng.choice([0, 0.25, 0.999]),
        item=rng.choice([ITEM, ITEM2, FOLDERS, ITEM.lower()]), field=rng.choice(["username", "password", "url", "", "f" * 65, "é", "é"]),
        summaries=summaries, category=rng.choice(["password", "credit-card", "secure-note", "wifi"]),
        fieldType=rng.choice(["plaintext", "password", "mfa", "attachment"]), system=rng.random() < 0.2)

# Approval limiter sequences and the authorization clock.
for i in range(40):
    uptimes = sorted(rng.choice([0, 1, 10, 30, 59.9, 60, 61, 120]) + rng.random() for _ in range(rng.randint(1, 12)))
    if rng.random() < 0.3:
        uptimes = list(reversed(uptimes))
    add("limiter", f"limiter-{i}", uptimes=uptimes)
for i in range(30):
    add("clock", f"clock-{i}", latest=T + rng.choice([-100, 0, 100]), now=T + rng.choice([-1000, 0, 5, 50]), startedAt=T,
        startedUptime=rng.choice([0, 100.5]), uptime=rng.choice([0, 50, 100.5, 300]))

# Owner session lock policy.
for i in range(60):
    add("session", f"session-{i}", unlockedAt=1000.0, lastActivity=1000.0 + rng.choice([0, 100, 299.5]),
        now=1000.0 + rng.choice([-1, 0, 299.999, 300, 400, 3599.9, 3600, 5000]), idle=rng.choice([300, 60, 0.5]), lifetime=rng.choice([3600, 600]))
for idle, lifetime in [(300, 3600), (0, 3600), (301, 3600), (300, 3601), (300, 0), (0.1, 1), (-1, 10)]:
    add("sessionLimits", f"limits-{idle}-{lifetime}", idle=idle, lifetime=lifetime)
for reason in ["client", "idle", "lifetime", "sleep", "displaySleep", "sessionInactive", "disconnect", "startup", "Idle", "", "other"]:
    add("lockReason", f"reason-{reason or 'empty'}", reason=reason)

# Audit events, hash links and queries.
operations = ["list", "read", "create", "update", "delete", "grant", "revoke", "grants", "audit", "auditRotate", "environmentPlan",
              "environmentEncrypt", "environmentRun", "vaultInspect", "vaultUnlock", "vaultInitialize", "vaultStatus", "vaultRename",
              "vaultDelete", "historyRepair", "authentication", "generate", "backup", "restore", "importPreview", "credentialImport"]
events = []
for i in range(60):
    event = {"id": f"{i:08X}-1111-4111-8111-111111111111", "time": iso(T + i * 37), "actor": rng.choice(["human", "agent:synthetic-agent", "agent:other-agent"]),
             "operation": rng.choice(operations), "outcome": rng.choice(["started", "succeeded", "denied", "failed"]),
             "requestID": f"{i:08X}-2222-4222-8222-222222222222"}
    if rng.random() < 0.6:
        event["itemID"] = rng.choice([ITEM, ITEM2])
    events.append(event)
previous = "0" * 64
for i, event in enumerate(events):
    add("auditDigest", f"digest-{i}", event=json.dumps(event), previous=previous if i % 3 else "f" * 64)
for name, event in [("unknown-op", dict(events[0], operation="steal")), ("unknown-key", dict(events[0], extra=1)),
                    ("bad-outcome", dict(events[0], outcome="maybe"))]:
    add("auditDigest", f"digest-{name}", event=json.dumps(event), previous=previous)
for i in range(50):
    query = {"limit": rng.choice([1, 100, 10_000, 0, 10_001])}
    if rng.random() < 0.5:
        query["actor"] = rng.choice(["human", "agent:synthetic-agent", "agent:", "agent:bad agent", "robot"])
    if rng.random() < 0.3:
        query["itemID"] = rng.choice([ITEM, ITEM2])
    if rng.random() < 0.3:
        query["outcome"] = rng.choice(["started", "succeeded", "denied", "failed"])
    if rng.random() < 0.4:
        query["since"] = T + rng.randint(0, 1200)
    if rng.random() < 0.4:
        query["until"] = T + rng.randint(0, 2400)
    add("auditQuery", f"query-{i}", query=query, events=[json.dumps(e) for e in rng.sample(events, 12)])

# Deterministic grant mutations.
choices = {"version": [1, 2, 3, None, "2", 1.0], "agent": ["synthetic-agent", "*", "", "a" * 65, "x y", "Agent.1"],
           "audience": ["exact", "anyAgent", "both", None], "lifetime": ["temporary", "extended", "untilRevoked", None],
           "approval": ["automatic", "onUse", None], "expiresAt": [iso(T + d) for d in (-1, 0, 1, 3600, 86_400, 86_401, 31_536_000)] + [None, "soon"],
           "issuedAt": [iso(T + d) for d in (-1, 0, 5)] + [None, "2026-01-02T03:04:05.5Z"], "authorizedAt": [iso(T), None],
           "fields": [["username"], [], ["*"], ["a", "a"], ["\u00e9", "e\u0301"], ["f" * 64], [1]],
           "itemIDs": [[ITEM], [], [ITEM, ITEM], ["bad"], [ITEM.lower(), ITEM2]], "extra": [1]}
for i in range(400):
    row = dict(rng.choice(pool))
    for _ in range(rng.randint(1, 3)):
        key = rng.choice(list(choices))
        value = rng.choice(choices[key])
        if value is None:
            row.pop(key, None)
        else:
            row[key] = value
    add("grant", f"fuzz-{i}", input=json.dumps(row, ensure_ascii=False), times=times, agents=agents)

# Keep the frozen case numbers and query results. The original Swift engine
# never recorded a digest for historyRepair, which now occupies the retired slot.
cases = [c for c in cases if c["op"] != "auditDigest" or json.loads(c["event"])["operation"] != "historyRepair"]
OUT.parent.mkdir(parents=True, exist_ok=True)
OUT.write_text(json.dumps({"version": 1, "cases": cases}, indent=1, ensure_ascii=False) + "\n")
print(f"Wrote {len(cases)} synthetic cases to {OUT.relative_to(ROOT)}")
