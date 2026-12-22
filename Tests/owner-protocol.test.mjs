// biome-ignore-all lint/performance/noAwaitInLoops: Requests share a stateful owner session and must run in order.
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { randomUUID } from "node:crypto";
import { once } from "node:events";
import { readFileSync } from "node:fs";
import { test } from "node:test";

const binary =
  process.env.CHAIN_OWNER_FIXTURE_BINARY ?? ".build/debug/ChainOwnerFixture";
const qrPixels = /^[ ▀▄█]+$/u;
const fourDigits = /^[0-9]{4}$/u;
const sixDigits = /^[0-9]{6}$/u;
const uuidText = /^[0-9a-f-]{36}$/u;
function client(args = []) {
  const child = spawn(binary, args, { stdio: ["pipe", "pipe", "pipe"] });
  let buffer = "",
    stderr = "",
    nextID = 0;
  const pending = new Map();
  child.stderr.on("data", (b) => {
    stderr += b;
  });
  child.stdout.on("data", (b) => {
    buffer += b;
    while (buffer.includes("\n")) {
      const end = buffer.indexOf("\n"),
        line = buffer.slice(0, end);
      buffer = buffer.slice(end + 1);
      const response = JSON.parse(line),
        request = pending.get(response.id);
      if (request) {
        pending.delete(response.id);
        request.resolve(response);
      }
    }
  });
  const exited = once(child, "exit");
  child.on("error", (e) => {
    for (const request of pending.values()) {
      request.reject(e);
    }
  });
  child.on("exit", () => {
    for (const request of pending.values()) {
      request.reject(new Error(`Owner exited: ${stderr}`));
    }
    pending.clear();
  });
  child.stdin.on("error", () => {
    // The exit handler reports a closed pipe to pending callers.
  });
  return {
    child,
    exited,
    call(method, params = {}) {
      nextID += 1;
      const id = nextID;
      return new Promise((resolve, reject) => {
        pending.set(id, { resolve, reject });
        child.stdin.write(
          `${JSON.stringify({ jsonrpc: "2.0", id, method, params })}\n`
        );
      });
    },
    raw(data) {
      return new Promise((resolve, reject) => {
        pending.set(null, { resolve, reject });
        child.stdin.write(Buffer.concat([data, Buffer.from("\n")]));
      });
    },
    async close() {
      child.stdin.end();
      await exited;
    },
    stderr: () => stderr,
  };
}
const record = {
  version: 3,
  label: "Synthetic PIN",
  category: "password",
  fields: { password: "synthetic-test-only" },
  metadata: { chain: { favorite: true } },
};

test("password edit rotates the reviewed revision and returns only the saved summary", async (t) => {
  const c = client();
  t.after(() => c.child.kill());
  const contract = JSON.parse(
    readFileSync(new URL("./Fixtures/password-edit.json", import.meta.url))
  );
  const id = randomUUID();
  const edit = (password, expectedRevision) =>
    c.call("record.password.edit", { id, password, expectedRevision });
  assert.equal(
    (await edit(contract.original, id)).error.data.code,
    "authenticationRequired"
  );
  await c.call("session.unlock");
  await c.call("vault.initialize");
  const login = {
    ...record,
    label: contract.label,
    tags: ["work"],
    fields: { username: contract.username, password: contract.original },
  };
  const first = (await c.call("record.create", { id, record: login })).result;
  for (const invalid of contract.invalid) {
    const { error } = await edit(invalid, first.revision);
    assert.equal(error.data.code, "invalidInput");
    assert.equal(error.data.mayHaveCommitted, false);
  }
  const receipt = (await edit(contract.replacement, first.revision)).result;
  const stale = (await edit(contract.original, first.revision)).error;
  assert.equal(stale.data.code, "conflict");
  assert.equal(stale.data.mayHaveCommitted, false);
  const { result: current } = await c.call("record.get", { id });
  assert.deepEqual(receipt, current.item.summary);
  assert.notEqual(current.revision, first.revision);
  assert.deepEqual(current.item, {
    ...first.item,
    summary: {
      ...first.item.summary,
      revision: receipt.revision,
      updatedAt: receipt.updatedAt,
    },
    fields: { ...first.item.fields, password: contract.replacement },
  });
  assert.equal(
    c.stderr().includes(contract.original) ||
      c.stderr().includes(contract.replacement),
    false
  );
});

test("owner activity lists bounded metadata after unlock and honors exact filters", async (t) => {
  const c = client();
  t.after(() => c.child.kill());
  assert.equal(
    (await c.call("audit.list")).error.data.code,
    "authenticationRequired"
  );
  await c.call("session.unlock");
  const { result } = await c.call("audit.list", {
    actor: "human",
    outcome: "succeeded",
    limit: 1,
  });
  assert.equal(result.length, 1);
  const [row] = result;
  assert.equal(row.actor, "human");
  assert.equal(row.operation, "authentication");
  assert.equal(row.outcome, "succeeded");
  assert.deepEqual(Object.keys(row).sort(), [
    "actor",
    "id",
    "operation",
    "outcome",
    "requestID",
    "time",
  ]);
  assert.deepEqual(
    (
      await c.call("audit.list", {
        actor: "agent:synthetic",
        itemID: randomUUID(),
      })
    ).result,
    []
  );
  for (const params of [
    { actor: "*" },
    { limit: 101 },
    { outcome: "unknown" },
    { secret: true },
  ]) {
    assert.equal(
      (await c.call("audit.list", params)).error.data.code,
      "invalidInput"
    );
  }
  await c.call("session.lock");
  assert.equal(
    (await c.call("audit.list")).error.data.code,
    "authenticationRequired"
  );
});

test("owner validation errors name the field without echoing its value", {
  timeout: 10_000,
}, async (t) => {
  const c = client();
  t.after(() => c.child.kill());
  await c.call("session.unlock");
  const hostile = `13\u001b]52;c;c3ludGhldGlj\u0007\u202e${"synthetic-long-".repeat(2000)}`;
  const card = {
    version: 1,
    label: "Synthetic card",
    category: "credit-card",
    fields: {
      number: "4111111111111111",
      expiryMonth: hostile,
      expiryYear: "2030",
    },
  };
  const wifi = {
    version: 1,
    label: "Synthetic",
    category: "wifi",
    fields: { ssid: "Example", authentication: "WPA", password: "short\nline" },
  };
  for (const [method, params, field] of [
    ["record.create", { record: card }, "expiryMonth"],
    ["record.validate", { record: card }, "expiryMonth"],
    ["record.create", { record: wifi }, "password"],
    [
      "record.batchCreate",
      {
        records: [
          { id: randomUUID(), record },
          { id: randomUUID(), record: wifi },
        ],
      },
      "password",
    ],
  ]) {
    const response = await c.call(method, params);
    assert.equal(response.error.code, -32_602, method);
    assert.equal(response.error.data.code, "invalidInput");
    assert.equal(response.error.data.field, field, method);
    const text = JSON.stringify(response);
    for (const fragment of [
      "c3ludGhldGlj",
      "]52",
      "\u202e",
      "synthetic-long",
      "short",
      "line",
    ]) {
      assert.equal(
        text.includes(fragment),
        false,
        `${method} echoed ${fragment}`
      );
    }
  }
  assert.deepEqual((await c.call("record.list")).result, []);
  // A rejection that no single field explains keeps the plain error.
  const unattributed = await c.call("record.create", { id: "bad", record });
  assert.equal(unattributed.error.data.code, "invalidInput");
  assert.equal("field" in unattributed.error.data, false);
  await c.close();
  assert.equal(c.stderr(), "");
});

test("owner rejects oversized protocol identifiers and keeps serving", {
  timeout: 5000,
}, async (t) => {
  const c = client();
  t.after(() => c.child.kill());
  const long = "\u0315".repeat(100_000) + "\u0300".repeat(100_000);
  for (const [field, prefix] of [
    ["jsonrpc", "2.0"],
    ["method", "session.lock"],
  ]) {
    const frame = {
      jsonrpc: "2.0",
      id: 7,
      method: "initialize",
      [field]: prefix + long,
    };
    const response = await c.raw(Buffer.from(JSON.stringify(frame)));
    assert.equal(response.error.code, -32_600);
    assert.equal(response.id, null);
  }
  assert.ok((await c.call("initialize")).result);
  assert.equal(c.stderr(), "");
  await c.close();
});

test("owner rejects oversized Unicode keys before canonical comparison and keeps serving", {
  timeout: 5000,
}, async (t) => {
  const c = client();
  t.after(() => c.child.kill());
  const key = `x${"\u0315".repeat(100_000)}${"\u0300".repeat(100_000)}`;
  const response = await c.raw(
    Buffer.from(
      JSON.stringify({
        jsonrpc: "2.0",
        id: 7,
        method: "initialize",
        params: { [key]: 0 },
      })
    )
  );
  assert.equal(response.error.code, -32_700);
  assert.equal(response.id, null);
  assert.ok((await c.call("initialize")).result);
  assert.equal(c.stderr(), "");
  await c.close();
});

test("owner Wi-Fi, single-use recovery and Recently Deleted work over real stdio", {
  timeout: 10_000,
}, async (t) => {
  const c = client();
  t.after(() => c.child.kill());
  const capabilities = (await c.call("initialize")).result;
  assert.equal(capabilities.wifiCredentials, true);
  assert.equal(capabilities.recentlyDeleted, true);
  assert.equal(
    (await c.call("trash.list")).error.data.code,
    "authenticationRequired"
  );
  assert.equal(
    (await c.call("trash.summaries")).error.data.code,
    "authenticationRequired"
  );
  await c.call("session.unlock");
  const id = randomUUID();
  const wifi = (
    await c.call("record.create", {
      id,
      record: {
        version: 1,
        label: "Synthetic network",
        category: "wifi",
        fields: {
          ssid: "Example",
          authentication: "WPA",
          password: "synthetic-password",
          hidden: "true",
        },
      },
    })
  ).result;
  assert.ok(wifi.revision);
  const deleted = (
    await c.call("trash.move", { id, expectedRevision: wifi.revision })
  ).result;
  assert.equal(deleted.canRestore, true);
  const summaries = (await c.call("trash.summaries")).result;
  assert.deepEqual(
    summaries.map((row) => row.id.toLowerCase()),
    [id]
  );
  const inspected = (
    await c.call("trash.inspect", { id, expectedRevision: deleted.revision })
  ).result;
  assert.equal(inspected.revision, deleted.revision);
  assert.ok(!JSON.stringify(inspected).includes("synthetic-password"));
  assert.equal(
    (await c.call("trash.inspect", { id, expectedRevision: "stale" })).error
      .data.code,
    "conflict"
  );
  assert.equal(
    (await c.call("trash.inspect", { id })).error.data.code,
    "invalidInput"
  );
  assert.equal(
    (await c.call("record.get", { id })).error.data.code,
    "notFound"
  );
  assert.ok(!(await c.call("record.list")).result.some((row) => row.id === id));
  assert.equal(
    (await c.call("trash.restore", { id, expectedRevision: "stale" })).error
      .data.code,
    "conflict"
  );
  assert.ok(
    (await c.call("trash.restore", { id, expectedRevision: deleted.revision }))
      .result
  );
  const restored = (await c.call("record.get", { id })).result;
  assert.deepEqual(restored.item.fields, wifi.item.fields);
  const again = (
    await c.call("trash.move", { id, expectedRevision: restored.revision })
  ).result;
  assert.ok(
    (await c.call("trash.purge", { id, expectedRevision: again.revision }))
      .result
  );
  assert.deepEqual((await c.call("trash.list")).result, []);
  const codeID = randomUUID();
  const code = (
    await c.call("record.create", {
      id: codeID,
      record: {
        version: 1,
        label: "Synthetic code",
        category: "recovery-code",
        fields: { value: "synthetic-once" },
      },
    })
  ).result;
  assert.deepEqual(
    (
      await c.call("recoveryCode.use", {
        id: codeID,
        expectedRevision: code.revision,
      })
    ).result,
    { code: "synthetic-once", state: "used" }
  );
  assert.equal(
    (
      await c.call("recoveryCode.use", {
        id: codeID,
        expectedRevision: code.revision,
      })
    ).error.data.code,
    "conflict"
  );
  await c.call("session.lock");
  assert.equal(
    (await c.call("trash.list")).error.data.code,
    "authenticationRequired"
  );
  assert.equal(
    (await c.call("trash.summaries")).error.data.code,
    "authenticationRequired"
  );
  await c.close();
  assert.equal(c.stderr(), "");
});

test("owner Wi-Fi QR is a revision-bound owner read and empty-only vault deletion refuses data", {
  timeout: 10_000,
}, async (t) => {
  const c = client();
  t.after(() => c.child.kill());
  const { methods } = (await c.call("initialize")).result;
  assert.ok(methods.includes("wifi.qr") && methods.includes("vault.delete"));
  assert.equal(
    (await c.call("wifi.qr", { id: randomUUID(), expectedRevision: "x" })).error
      .data.code,
    "authenticationRequired"
  );
  await c.call("session.unlock");
  const id = randomUUID();
  const wifi = (
    await c.call("record.create", {
      id,
      record: {
        version: 1,
        label: "Synthetic network",
        category: "wifi",
        fields: {
          ssid: "Example",
          authentication: "WPA",
          password: "synthetic-password",
        },
      },
    })
  ).result;
  assert.equal(
    (await c.call("wifi.qr", { id, expectedRevision: "stale" })).error.data
      .code,
    "conflict"
  );
  assert.equal(
    (await c.call("wifi.qr", { id })).error.data.code,
    "invalidInput"
  );
  assert.equal(
    (await c.call("wifi.qr", { id, expectedRevision: wifi.revision, extra: 1 }))
      .error.data.code,
    "invalidInput"
  );
  const qr = (await c.call("wifi.qr", { id, expectedRevision: wifi.revision }))
    .result;
  assert.deepEqual(Object.keys(qr).sort(), ["lines", "png", "width"]);
  assert.ok(qr.width > 20 && qr.lines.length === Math.ceil(qr.width / 2));
  assert.ok(
    qr.lines.every(
      (line) => [...line].length === qr.width && qrPixels.test(line)
    )
  );
  assert.ok(
    Buffer.from(qr.png, "base64")
      .subarray(0, 8)
      .equals(Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]))
  );
  const note = (
    await c.call("record.create", {
      record: {
        version: 1,
        label: "Synthetic note",
        category: "secure-note",
        fields: { value: "n" },
      },
    })
  ).result;
  assert.equal(
    (
      await c.call("wifi.qr", {
        id: note.item.summary.id,
        expectedRevision: note.revision,
      })
    ).error.data.code,
    "invalidInput"
  );
  // A vault with entries (or Recently Deleted items) is never deleted.
  assert.equal((await c.call("vault.delete")).error.data.code, "conflict");
  for (const entry of [wifi, note]) {
    const trashed = (
      await c.call("trash.move", {
        id: entry.item.summary.id,
        expectedRevision: entry.revision,
      })
    ).result;
    assert.equal((await c.call("vault.delete")).error.data.code, "conflict");
    assert.ok(
      (
        await c.call("trash.purge", {
          id: entry.item.summary.id,
          expectedRevision: trashed.revision,
        })
      ).result
    );
  }
  assert.equal(
    (await c.call("vault.delete", { force: true })).error.data.code,
    "invalidInput"
  );
  assert.deepEqual((await c.call("vault.delete")).result, { deleted: true });
  assert.equal((await c.call("vault.status")).result.initialized, false);
  assert.equal(
    (await c.call("record.list")).error.data.code,
    "vaultNotInitialized"
  );
  await c.close();
  assert.equal(c.stderr(), "");
});

test("owner rejects duplicate keys and excessive nesting without unlocking", {
  timeout: 5000,
}, async (t) => {
  const c = client();
  t.after(() => c.child.kill());
  for (const frame of [
    '{"jsonrpc":"2.0","id":1,"method":"capabilities","method":"session.unlock"}',
    '{"jsonrpc":"2.0","id":1,"i\\u0064":2,"method":"session.unlock"}',
    `{"jsonrpc":"2.0","id":1,"method":"session.unlock","params":${"[".repeat(65)}0${"]".repeat(65)}}`,
  ]) {
    assert.equal((await c.raw(Buffer.from(frame))).error.code, -32_700);
    assert.equal((await c.call("session.status")).result.locked, true);
  }
  await c.close();
  assert.equal(c.stderr(), "");
});

test("owner folders, explicit storage changes and checked standing grants round-trip", {
  timeout: 10_000,
}, async (t) => {
  const c = client();
  t.after(() => c.child.kill());
  await c.call("session.unlock");
  const id = randomUUID(),
    local = { ...record, version: 4, storagePolicy: "localOnly" };
  const created = (await c.call("record.create", { id, record: local })).result;
  assert.equal(created.item.summary.storagePolicy, "localOnly");
  assert.equal(
    (
      await c.call("record.replace", {
        id,
        record,
        expectedRevision: created.revision,
      })
    ).error.data.code,
    "conflict"
  );
  const synced = (
    await c.call("record.replace", {
      id,
      record,
      expectedRevision: created.revision,
      allowStoragePolicyChange: true,
    })
  ).result;
  assert.ok(synced);
  const folder = {
    id: randomUUID(),
    name: "Synthetic",
    symbol: "folder",
    color: "purple",
  };
  const catalog = (
    await c.call("folder.replace", {
      folders: [folder],
      expectedRevision: null,
    })
  ).result;
  assert.ok(catalog.revision);
  assert.ok(
    (
      await c.call("folder.assign", {
        id,
        folderID: folder.id,
        expectedRevision: synced.revision,
      })
    ).result
  );
  const snapshot = (await c.call("vault.snapshot")).result;
  assert.equal(snapshot.records.length, 1);
  assert.equal(snapshot.folders.length, 1);
  const old = (
    await c.call("grant.create", {
      audience: "anyAgent",
      lifetime: "untilRevoked",
      approval: "onUse",
      itemIDs: [id],
      fields: ["password"],
    })
  ).result;
  assert.equal(old.version, 2);
  assert.equal(old.issuedAt, undefined);
  assert.ok(old.authorizedAt);
  const desired = {
    ...old,
    id: randomUUID(),
    audience: "exact",
    agent: "synthetic-agent",
  };
  assert.ok(
    (
      await c.call("grant.replaceForItem", {
        id,
        expected: [old],
        desired: [desired],
      })
    ).result
  );
  assert.equal(
    (await c.call("grant.replaceForItem", { id, expected: [old], desired: [] }))
      .error.data.code,
    "conflict"
  );
  const current = (await c.call("record.get", { id })).result;
  assert.ok(
    (await c.call("record.delete", { id, expectedRevision: current.revision }))
      .result
  );
  assert.equal((await c.call("grant.list")).result.length, 0);
  await c.close();
});

test("owner session authenticates once for a complete client-ID CRUD flow", {
  timeout: 10_000,
}, async (t) => {
  const c = client();
  t.after(() => c.child.kill());
  assert.equal(
    (await c.call("vault.snapshot")).error.data.code,
    "authenticationRequired"
  );
  assert.equal((await c.call("capabilities")).result.ownerSession, true);
  assert.equal((await c.call("session.unlock")).result.locked, false);
  const id = randomUUID(),
    first = (await c.call("record.create", { id, record })).result;
  assert.equal(first.item.summary.id.toLowerCase(), id);
  const snapshot = (await c.call("vault.snapshot")).result;
  assert.equal(snapshot.records.length, 1);
  assert.equal(snapshot.records[0].item.fields.password, "synthetic-test-only");
  const second = (
    await c.call("record.replace", {
      id,
      record,
      expectedRevision: first.revision,
    })
  ).result;
  assert.notEqual(second.revision, first.revision);
  assert.equal(
    (await c.call("record.delete", { id, expectedRevision: first.revision }))
      .error.data.code,
    "conflict"
  );
  assert.ok(
    (await c.call("record.delete", { id, expectedRevision: second.revision }))
      .result
  );
  assert.equal((await c.call("vault.snapshot")).result.records.length, 0);
  await c.call("session.lock");
  assert.equal(
    (await c.call("record.list")).error.data.code,
    "authenticationRequired"
  );
  await c.close();
  assert.equal(c.stderr(), "");
});

test("pipelined lock interrupts native-authentication wait and cannot reopen", {
  timeout: 10_000,
}, async (t) => {
  const c = client(["--slow-auth"]);
  t.after(() => c.child.kill());
  const unlocking = c.call("session.unlock");
  await new Promise((r) => setTimeout(r, 100));
  const locking = c.call("session.lock");
  assert.equal((await unlocking).error.data.code, "cancelled");
  assert.equal((await locking).result.locked, true);
  assert.equal((await c.call("session.status")).result.locked, true);
  await c.close();
});

test("EOF during authentication promptly ends session without returning secrets", {
  timeout: 5000,
}, async (t) => {
  const c = client(["--slow-auth"]);
  t.after(() => c.child.kill());
  const pending = c.call("session.unlock").catch(() => null);
  c.child.stdin.end();
  await c.exited;
  await pending;
});

test("oversized frame including newline closes the pipe; input is never echoed", {
  timeout: 5000,
}, async (t) => {
  const c = client();
  t.after(() => c.child.kill());
  c.child.stdin.write(`synthetic-private-marker${"x".repeat(1_048_576)}\n`);
  await c.exited;
  assert.equal(c.stderr().includes("synthetic-private-marker"), false);
});

test("generator and explicit browser import work through the owner session", {
  timeout: 5000,
}, async (t) => {
  const c = client();
  t.after(() => c.child.kill());
  await c.call("session.unlock");
  assert.match(
    (await c.call("generate", { kind: "pin", length: 4 })).result.value,
    fourDigits
  );
  assert.equal(
    (
      await c.call("generate", { kind: "passphrase", separator: " " })
    ).result.value.split(" ").length,
    6
  );
  const params = {
    format: "chrome-csv",
    csv: "name,url,username,password\nSynthetic,http://router.local/login?next=admin,,1234\n",
  };
  assert.equal(
    (await c.call("import.preview", params)).result[0].status,
    "insert"
  );
  assert.equal((await c.call("record.list")).result.length, 0);
  assert.equal(
    (await c.call("import.apply", params)).result[0].status,
    "insert"
  );
  assert.equal((await c.call("autofill.identities")).result[0].username, "");
  await c.close();
});

test("a second account on the same site imports under its username and reruns change nothing", {
  timeout: 5000,
}, async (t) => {
  const c = client();
  t.after(() => c.child.kill());
  await c.call("session.unlock");
  const params = {
    format: "chrome-csv",
    csv:
      "name,url,username,password,note\n" +
      "github.com,https://github.com/login,alice@example.test,synthetic-a,\ngithub.com,https://github.com/login,bob@example.test,synthetic-b,\n",
  };
  const preview = (await c.call("import.preview", params)).result;
  assert.deepEqual(preview, [
    { category: "password", row: 2, status: "insert" },
    {
      category: "password",
      label: "github.com (bob@example.test)",
      row: 3,
      status: "insert",
    },
  ]);
  assert.equal((await c.call("record.list")).result.length, 0);
  await c.call("import.apply", params);
  assert.deepEqual(
    (await c.call("record.list")).result.map((r) => r.label).sort(),
    ["github.com", "github.com (bob@example.test)"]
  );
  assert.deepEqual(
    (await c.call("import.apply", params)).result.map((r) => r.status),
    ["unchanged", "unchanged"]
  );
  assert.equal((await c.call("record.list")).result.length, 2);
  await c.close();
});

test("snapshot setup headroom preserves the separate short-idle fixture contract", {
  timeout: 5000,
}, async (t) => {
  for (const [mode, locked] of [
    ["--short-idle", true],
    ["--snapshot-idle", false],
  ]) {
    const c = client([mode]);
    t.after(() => c.child.kill());
    assert.equal((await c.call("session.unlock")).result.locked, false);
    await new Promise((r) => setTimeout(r, 600));
    assert.equal((await c.call("session.status")).result.locked, locked, mode);
    await c.close();
  }
});

for (const mode of ["--output-idle", "flush-deadline"]) {
  test(`a non-reading parent closes on ${mode}`, {
    timeout: 15_000,
  }, async (t) => {
    const c = client(mode === "flush-deadline" ? [] : [mode]);
    t.after(() => c.child.kill());
    await c.call("session.unlock");
    // Model a low-priority CI scheduling delay. Setup must not consume the entire
    // fixture idle window before this test reaches the blocked-output scenario.
    await new Promise((r) => setTimeout(r, 350));
    // Over the socket buffer, under the per-frame/record bounds. Synthetic fields only.
    const fields = Object.fromEntries(
      Array.from({ length: 30 }, (_, i) => [
        i === 0 ? "value" : `field${i}`,
        "x".repeat(16_000),
      ])
    );
    const fieldTypes = Object.fromEntries(
      Object.keys(fields)
        .slice(1)
        .map((k) => [k, "password"])
    );
    const note = {
      version: 2,
      label: "Synthetic large note",
      category: "secure-note",
      fields,
      fieldTypes,
    };
    // Several records exceed pipe capacity independently of OS socket-buffer tuning.
    for (let i = 0; i < 3; i += 1) {
      const created = await c.call("record.create", {
        id: randomUUID(),
        record: { ...note, label: `Synthetic large note ${i}` },
      });
      assert.ok(created.result);
      assert.equal((await c.call("session.activity")).result.locked, false);
    }
    c.child.stdout.pause();
    c.child.stdin.write(
      `${JSON.stringify({ jsonrpc: "2.0", id: 999, method: "vault.snapshot" })}\n`
    );
    const started = performance.now();
    await c.exited;
    assert.ok(
      performance.now() - started < (mode === "flush-deadline" ? 7000 : 4000)
    );
  });
}

test("an import with invalid rows is refused by row number without writing or echoing values", {
  timeout: 5000,
}, async (t) => {
  const c = client();
  t.after(() => c.child.kill());
  await c.call("session.unlock");
  const marker = "synthetic-invalid-marker";
  const params = {
    format: "chrome-csv",
    csv:
      "name,url,username,password,note\nexample.test,https://example.test,alice,synthetic-a,\n" +
      `${marker},https://${marker}.test,${marker}-user,,${marker}-note\n`,
  };
  const preview = (await c.call("import.preview", params)).result;
  assert.deepEqual(
    preview.map((row) => row.status),
    ["insert", "invalidInput"]
  );
  const refused = await c.call("import.apply", params);
  assert.equal(refused.error.code, -32_602);
  assert.deepEqual(refused.error.data, {
    code: "invalidInput",
    invalidRows: [3],
    mayHaveCommitted: false,
    message: "Check the arguments and input format with chain help COMMAND.",
  });
  assert.equal(JSON.stringify(refused).includes(marker), false);
  assert.equal((await c.call("record.list")).result.length, 0);
  await c.close();
});

test("OTP URI import keeps its chosen ID and login link in one saved record", {
  timeout: 5000,
}, async (t) => {
  const c = client(["--encrypted-audit"]);
  t.after(() => c.child.kill());
  await c.call("session.unlock");
  const loginID = randomUUID(),
    id = randomUUID();
  const login = (await c.call("record.create", { id: loginID, record })).result;
  const imported = await c.call("totp.import", {
    id,
    loginID,
    label: "Synthetic MFA",
    uri: "otpauth://totp/Synthetic?secret=JBSWY3DPEHPK3PXP",
  });
  assert.equal(imported.result.item.summary.id.toLowerCase(), id);
  assert.equal(
    imported.result.item.summary.linkedLoginID.toLowerCase(),
    loginID
  );
  assert.match((await c.call("totp.get", { id })).result.code, sixDigits);
  assert.match(
    (
      await c.call("totp.get", {
        id,
        expectedRevision: imported.result.revision,
      })
    ).result.code,
    sixDigits
  );
  assert.equal(
    (await c.call("totp.get", { id, expectedRevision: "stale-selection" }))
      .error.data.code,
    "conflict"
  );
  assert.equal(
    (await c.call("totp.get", { id, expectedRevision: null })).error.data.code,
    "invalidInput"
  );
  const selection = { id: loginID, expectedRevision: login.revision };
  assert.deepEqual((await c.call("autofill.password", selection)).result, {
    username: "",
    password: record.fields.password,
  });
  const linked = {
    ...selection,
    otpID: id,
    otpRevision: imported.result.revision,
  };
  const filled = (await c.call("autofill.code", linked)).result;
  assert.deepEqual(Object.keys(filled), ["code"]);
  assert.match(filled.code, sixDigits);
  for (const key of ["expectedRevision", "otpRevision"]) {
    assert.equal(
      (await c.call("autofill.code", { ...linked, [key]: "stale" })).error.data
        .code,
      "conflict"
    );
  }
  const other = randomUUID();
  const unrelated = (
    await c.call("record.create", {
      id: other,
      record: {
        ...record,
        label: "Other synthetic login",
        fields: { username: "other", password: "synthetic-other" },
      },
    })
  ).result;
  assert.equal(
    (
      await c.call("autofill.code", {
        ...linked,
        id: other,
        expectedRevision: unrelated.revision,
      })
    ).error.data.code,
    "conflict"
  );
  assert.equal(
    (
      await c.call("autofill.password", {
        ...selection,
        expectedRevision: "stale",
      })
    ).error.data.code,
    "conflict"
  );
  for (const itemID of [loginID, id]) {
    const rows = (await c.call("audit.list", { itemID })).result;
    assert.ok(
      rows.some(
        (r) =>
          r.actor === "human" &&
          r.operation === "read" &&
          r.outcome === "succeeded"
      )
    );
    assert.ok(
      rows.some(
        (r) =>
          r.actor === "human" &&
          r.operation === "read" &&
          r.outcome === "failed"
      )
    );
    assert.equal(JSON.stringify(rows).includes(record.fields.password), false);
  }
  const grant = await c.call("grant.create", {
    agent: "synthetic",
    itemIDs: [id],
    fields: ["value"],
    ttlSeconds: 60,
  });
  assert.equal(grant.error.data.code, "denied");
  await c.close();
});

test("owner framing rejects BOM-less UTF-16 instead of auto-detecting it", {
  timeout: 5000,
}, async (t) => {
  const c = client();
  t.after(() => c.child.kill());
  const data = Buffer.from(
    JSON.stringify({ jsonrpc: "2.0", id: 1, method: "capabilities" }),
    "utf16le"
  );
  assert.equal((await c.raw(data)).error.code, -32_700);
  assert.equal((await c.call("session.status")).result.locked, true);
  await c.close();
});

test("owner discovery, metadata search, health and reviewed client revocation stay owner-only", {
  timeout: 10_000,
}, async (t) => {
  const c = client();
  t.after(() => c.child.kill());
  const capabilities = (await c.call("initialize")).result;
  for (const method of [
    "record.search",
    "security.check",
    "grant.revocationPlan",
    "grant.revokeAgent",
    "folder.repair",
  ]) {
    assert.ok(capabilities.methods.includes(method));
    assert.equal(
      (await c.call(method)).error.data.code,
      "authenticationRequired"
    );
  }
  assert.equal(capabilities.signedIntegrationVerified, false);
  assert.equal(capabilities.passkeys, false);
  await c.call("session.unlock");
  const id = randomUUID();
  await c.call("record.create", {
    id,
    record: {
      ...record,
      fields: {
        password: "synthetic-secret-marker",
        username: "fixture-user",
        url: "https://example.test/concealed-path",
      },
      tags: ["fixture-tag"],
    },
  });
  assert.equal(
    (await c.call("record.search", { query: "example.test" })).result.length,
    1
  );
  assert.equal(
    (await c.call("record.search", { query: "synthetic-secret-marker" })).result
      .length,
    0
  );
  assert.equal(
    (await c.call("record.search", { query: "concealed-path" })).result.length,
    0
  );
  assert.equal(
    (await c.call("record.search", { query: "fixture", category: "unknown" }))
      .error.data.code,
    "invalidInput"
  );
  const health = (await c.call("security.check")).result;
  assert.equal(health.checked, 1);
  assert.equal(health.breachChecked, false);
  assert.equal(
    (await c.call("security.check", { breaches: true })).error.data.code,
    "invalidInput"
  );
  assert.equal(
    JSON.stringify(health).includes("synthetic-secret-marker"),
    false
  );
  const grant = (
    await c.call("grant.create", {
      audience: "anyAgent",
      lifetime: "untilRevoked",
      itemIDs: [id],
      fields: ["username"],
    })
  ).result;
  assert.equal(
    (await c.call("grant.list", { agent: "fixture-app" })).result.length,
    1
  );
  const plan = (await c.call("grant.revocationPlan", { agent: "fixture-app" }))
    .result;
  assert.deepEqual(plan.sharedGrantIDs, [grant.id]);
  assert.equal(
    (
      await c.call("grant.revokeAgent", {
        agent: "fixture-app",
        expectedRevision: plan.revision,
      })
    ).error.data.code,
    "confirmationMismatch"
  );
  const revoked = (
    await c.call("grant.revokeAgent", {
      agent: "fixture-app",
      expectedRevision: plan.revision,
      includeAnyAgent: true,
    })
  ).result;
  assert.equal(revoked.complete, true);
  assert.deepEqual(revoked.remainingGrantIDs, []);
  assert.equal((await c.call("record.list")).result.length, 1);
  await c.close();
  assert.equal(c.stderr(), "");
});

test("a stalled owner operation closes at the production request deadline", {
  timeout: 70_000,
}, async (t) => {
  const c = client(["--stalled-auth"]);
  t.after(() => c.child.kill());
  const started = performance.now();
  const pending = assert.rejects(c.call("session.unlock"));
  await c.exited;
  await pending;
  const elapsed = performance.now() - started;
  assert.ok(elapsed >= 59_000 && elapsed < 65_000);
  assert.equal(c.stderr(), "");
});

test("interrupted import returns redacted progress and retry reconciles saved records", {
  timeout: 10_000,
}, async (t) => {
  const c = client(["--import-failure"]);
  t.after(() => c.child.kill());
  await c.call("session.unlock");
  const params = {
    format: "generic-csv",
    csv: "title,password\nSynthetic first,synthetic-one\nSynthetic second,synthetic-two\nSynthetic third,synthetic-three\n",
  };
  const failed = await c.call("import.apply", params);
  assert.equal(failed.error.data.code, "auditFailure");
  assert.equal(failed.error.data.mayHaveCommitted, true);
  const progress = failed.error.data.importProgress;
  assert.deepEqual(
    progress.attempts.map((a) => [a.row, a.category, a.completed]),
    [
      [2, "password", true],
      [3, "password", false],
    ]
  );
  assert.equal(progress.unattemptedCount, 1);
  assert.equal(JSON.stringify(failed).includes("synthetic-"), false);
  assert.equal(JSON.stringify(failed).includes("Synthetic"), false);
  for (const attempt of progress.attempts) {
    const fetched = await c.call("record.get", { id: attempt.id });
    assert.equal(fetched.result.item.summary.id, attempt.id);
  }
  assert.deepEqual(
    (await c.call("import.preview", params)).result.map((r) => r.status),
    ["unchanged", "unchanged", "insert"]
  );
  assert.ok((await c.call("import.apply", params)).result);
  assert.equal((await c.call("record.list")).result.length, 3);
  assert.equal((await c.call("grant.list")).result.length, 0);
  await c.close();
  assert.equal(c.stderr(), "");
});

test("pipelined lock stops subsequent import writes after native work returns", {
  timeout: 10_000,
}, async (t) => {
  const c = client(["--slow-write"]);
  t.after(() => c.child.kill());
  await c.call("session.unlock");
  const started = once(c.child.stderr, "data");
  const pending = c.call("import.apply", {
    format: "generic-csv",
    csv: "title,password\nSynthetic first,synthetic-one\nSynthetic second,synthetic-two\nSynthetic third,synthetic-three\n",
  });
  assert.ok(String((await started)[0]).includes("synthetic-write-completed"));
  const lock = c.call("session.lock");
  const result = await pending;
  assert.equal(result.error.code, -32_001);
  assert.equal(result.error.data.code, "authenticationRequired");
  assert.equal(result.error.data.mayHaveCommitted, true);
  assert.equal(result.error.data.importProgress.attempts.length, 1);
  assert.equal(result.error.data.importProgress.unattemptedCount, 2);
  assert.equal(JSON.stringify(result).includes("synthetic-one"), false);
  assert.equal((await lock).result.locked, true);
  await c.call("session.unlock");
  assert.equal((await c.call("record.list")).result.length, 1);
  await c.close();
  assert.equal(c.stderr(), "synthetic-write-completed\n");
});

test("AutoFill suggestions exclude protected fields and URL path/query/fragment", {
  timeout: 10_000,
}, async (t) => {
  const c = client();
  t.after(() => c.child.kill());
  assert.equal(
    (await c.call("autofill.identities")).error.data.code,
    "authenticationRequired"
  );
  await c.call("session.unlock");
  const id = randomUUID(),
    url =
      "https://example.test:8443/synthetic-path?token=synthetic-query#synthetic-fragment";
  const saved = await c.call("record.create", {
    id,
    record: {
      version: 2,
      label: "Synthetic",
      category: "password",
      fields: {
        password: "synthetic-password",
        username: "synthetic-hidden-user",
        url,
      },
      fieldTypes: { username: "password" },
    },
  });
  assert.ok(saved.result);
  const identities = (await c.call("autofill.identities")).result;
  assert.equal(identities.length, 1);
  assert.equal(identities[0].username, "");
  assert.equal(identities[0].website, "https://example.test:8443");
  for (const secret of [
    "synthetic-password",
    "synthetic-hidden-user",
    "synthetic-path",
    "synthetic-query",
    "synthetic-fragment",
  ]) {
    assert.equal(JSON.stringify(identities).includes(secret), false);
  }
  assert.equal(
    (await c.call("record.get", { id })).result.item.fields.url,
    url
  );
  await c.close();
  assert.equal(c.stderr(), "");
});

test("unknown grant constraints and duplicate scopes cannot replace owner policy", {
  timeout: 10_000,
}, async (t) => {
  const c = client();
  t.after(() => c.child.kill());
  await c.call("session.unlock");
  const id = randomUUID();
  assert.ok((await c.call("record.create", { id, record })).result);
  const old = (
    await c.call("grant.create", {
      agent: "synthetic",
      itemIDs: [id],
      fields: ["password"],
      lifetime: "untilRevoked",
      approval: "onUse",
    })
  ).result;
  assert.ok(old);
  const desired = {
    ...old,
    id: randomUUID(),
    approval: "automatic",
    requiresOwnerApproval: true,
  };
  const rejected = await c.call("grant.replaceForItem", {
    id,
    expected: [old],
    desired: [desired],
  });
  assert.equal(rejected.error.data.code, "invalidInput");
  assert.deepEqual((await c.call("grant.list")).result, [old]);
  for (const args of [
    { itemIDs: [id, id.toUpperCase()], fields: ["password"] },
    { itemIDs: [id], fields: ["password", "password"] },
  ]) {
    const response = await c.call("grant.create", {
      agent: "synthetic",
      ttlSeconds: 60,
      ...args,
    });
    assert.equal(response.error.data.code, "invalidInput");
  }
  assert.deepEqual((await c.call("grant.list")).result, [old]);
  await c.close();
  assert.equal(c.stderr(), "");
});

test("reviewed grant revocation rejects stale and unsupported scope before mutation", {
  timeout: 10_000,
}, async (t) => {
  const c = client();
  t.after(() => c.child.kill());
  assert.ok(
    (await c.call("initialize")).result.methods.includes("grant.revokeReviewed")
  );
  assert.equal(
    (await c.call("grant.revokeReviewed")).error.data.code,
    "authenticationRequired"
  );
  await c.call("session.unlock");
  const id = randomUUID();
  await c.call("record.create", { id, record });
  const grant = (
    await c.call("grant.create", {
      agent: "synthetic-reviewed",
      itemIDs: [id],
      fields: ["password"],
      ttlSeconds: 60,
    })
  ).result;
  assert.ok(grant);
  assert.equal(
    (
      await c.call("grant.revokeReviewed", {
        expected: { ...grant, fields: ["username"] },
      })
    ).error.data.code,
    "conflict"
  );
  assert.equal(
    (
      await c.call("grant.revokeReviewed", {
        expected: { ...grant, unsupported: true },
      })
    ).error.data.code,
    "invalidInput"
  );
  assert.equal((await c.call("grant.list")).result.length, 1);
  assert.equal(
    (await c.call("grant.revokeReviewed", { expected: grant })).result.revoked,
    true
  );
  assert.equal((await c.call("grant.list")).result.length, 0);
  assert.equal(
    (await c.call("grant.revokeReviewed", { expected: grant })).error.data.code,
    "conflict"
  );
  assert.equal((await c.call("record.list")).result.length, 1);
  await c.close();
  assert.equal(c.stderr(), "");
});

test("owner favorites preserve app metadata and reject stale, invalid and locked writes", {
  timeout: 5000,
}, async (t) => {
  const c = client();
  t.after(() => c.child.kill());
  const capabilities = (await c.call("capabilities")).result;
  assert.equal(capabilities.favorites, true);
  assert.equal(
    (await c.call("favorite.list")).error.data.code,
    "authenticationRequired"
  );
  await c.call("session.unlock");
  const id = randomUUID();
  const original = {
    version: 3,
    label: "Synthetic favorite",
    category: "api-key",
    fields: { value: "synthetic-never-in-receipt" },
    metadata: {
      chain: { favorite: true, provider: "Preserve provider" },
      other: "Preserve metadata",
    },
  };
  const saved = (await c.call("record.create", { id, record: original }))
    .result;
  const first = (await c.call("favorite.get", { id })).result;
  assert.equal(first.favorite, true);
  assert.equal(first.revision, saved.revision);
  assert.equal((await c.call("favorite.list")).result.length, 1);
  const removed = (
    await c.call("favorite.set", {
      id,
      favorite: false,
      expectedRevision: first.revision,
    })
  ).result;
  assert.equal(removed.favorite, false);
  assert.notEqual(removed.revision, first.revision);
  assert.ok(!JSON.stringify(removed).includes("synthetic-never-in-receipt"));
  assert.deepEqual((await c.call("favorite.list")).result, []);
  assert.equal(
    (
      await c.call("favorite.set", {
        id,
        favorite: true,
        expectedRevision: first.revision,
      })
    ).error.data.code,
    "conflict"
  );
  for (const extra of [{}, { favorite: "true" }]) {
    assert.equal(
      (
        await c.call("favorite.set", {
          id,
          expectedRevision: removed.revision,
          ...extra,
        })
      ).error.data.code,
      "invalidInput"
    );
  }
  const current = (await c.call("record.get", { id })).result.item;
  assert.deepEqual(current.fields, original.fields);
  assert.equal(current.metadata.chain.provider, "Preserve provider");
  assert.equal(current.metadata.other, "Preserve metadata");
  assert.equal(current.metadata.chain.favorite, false);
  await c.call("session.lock");
  assert.equal(
    (
      await c.call("favorite.set", {
        id,
        favorite: true,
        expectedRevision: removed.revision,
      })
    ).error.data.code,
    "authenticationRequired"
  );
  await c.close();
  assert.equal(c.stderr(), "");
});

test("opt-in exit-on-lock closes an expired owner without treating status polling as activity", {
  timeout: 5000,
}, async (t) => {
  const c = client(["--exit-on-lock", "--short-idle"]);
  t.after(() => c.child.kill());
  await c.call("initialize");
  assert.equal((await c.call("session.unlock")).result.locked, false);
  await c.call("session.status");
  const [code] = await c.exited;
  assert.equal(code, 0);
});

test("opt-in exit-on-lock preserves the default reusable owner transport", {
  timeout: 5000,
}, async (t) => {
  const c = client();
  t.after(() => c.child.kill());
  await c.call("session.unlock");
  assert.equal((await c.call("session.lock")).result.locked, true);
  assert.equal((await c.call("session.unlock")).result.locked, false);
  await c.close();
});

test("owner copy projection keeps seeds and attachments private and binds revisions", async (t) => {
  const c = client();
  t.after(() => c.child.kill());
  assert.equal(
    (await c.call("record.inspect", { id: randomUUID() })).error.data.code,
    "authenticationRequired"
  );
  assert.equal(
    (
      await c.call("field.copy", {
        id: randomUUID(),
        field: "password",
        expectedRevision: "stale",
      })
    ).error.data.code,
    "authenticationRequired"
  );
  await c.call("session.unlock");
  const id = randomUUID();
  const receipt = (
    await c.call("record.create", {
      id,
      record: {
        ...record,
        fields: { password: "synthetic-secret", otp: "JBSWY3DPEHPK3PXP" },
        fieldTypes: { otp: "mfa" },
      },
    })
  ).result;
  const inspected = (await c.call("record.inspect", { id })).result;
  assert.deepEqual(inspected.fields, ["otp", "password"]);
  assert.ok(!JSON.stringify(inspected).includes("synthetic-secret"));
  assert.ok(!JSON.stringify(inspected).includes("JBSWY"));
  const password = (
    await c.call("field.copy", {
      id,
      field: "password",
      expectedRevision: receipt.revision,
    })
  ).result;
  assert.equal(password.value, "synthetic-secret");
  const otp = (
    await c.call("field.copy", {
      id,
      field: "otp",
      expectedRevision: receipt.revision,
    })
  ).result;
  assert.match(otp.value, sixDigits);
  assert.ok(otp.expiresAt);
  assert.equal(
    (
      await c.call("field.copy", {
        id,
        field: "otp",
        expectedRevision: "stale",
      })
    ).error.data.code,
    "conflict"
  );
  assert.equal(
    (await c.call("field.copy", { id, field: "otp" })).error.data.code,
    "invalidInput"
  );
  const changed = (
    await c.call("record.replace", {
      id,
      expectedRevision: receipt.revision,
      record: {
        ...record,
        fields: { password: "synthetic-new", otp: "JBSWY3DPEHPK3PXP" },
        fieldTypes: { otp: "mfa" },
      },
    })
  ).result;
  assert.deepEqual(changed.item.metadata, record.metadata);
  assert.equal(
    (
      await c.call("field.copy", {
        id,
        field: "password",
        expectedRevision: receipt.revision,
      })
    ).error.data.code,
    "conflict"
  );
  await c.close();
});

test("clipboard lease rejects malformed, expired and oversized input without storage access", {
  timeout: 10_000,
}, async () => {
  const future = Date.now() / 1000 + 10;
  for (const frame of [
    `{"value":"synthetic-only","value":"synthetic-other","expiresAt":${future}}\n`,
    `${JSON.stringify({ value: "synthetic-only", expiresAt: Date.now() / 1000 - 1 })}\n`,
    `${JSON.stringify({ value: "synthetic-only", expiresAt: Date.now() / 1000 + 60 })}\n`,
    `${JSON.stringify({ value: `synthetic-${"x".repeat(16_384)}`, expiresAt: future })}\n`,
    "x".repeat(131_073),
    `{"value":"synthetic-only","expiresAt":${future},"unknown":true}\n`,
  ]) {
    const child = spawn(binary, ["clipboard-lease", "--stdio"], {
      stdio: ["pipe", "pipe", "pipe"],
    });
    const exited = once(child, "exit");
    let stdout = "";
    child.stdout.on("data", (b) => {
      stdout += b;
    });
    child.stdin.on("error", () => {
      // Rejecting the frame can close stdin before the writer finishes.
    });
    child.stdin.end(frame);
    const [code] = await exited;
    assert.equal(code, 1);
    assert.equal(stdout, "");
  }
});

test("owner masked presentation exposes public fields but never secret values or OTP seeds", async (t) => {
  const c = client();
  t.after(() => c.child.kill());
  const id = randomUUID();
  assert.equal(
    (await c.call("record.present", { id })).error.data.code,
    "authenticationRequired"
  );
  await c.call("session.unlock");
  const saved = (
    await c.call("record.create", {
      id,
      record: {
        ...record,
        fields: {
          username: "synthetic-user",
          password: "synthetic-password",
          otp: "JBSWY3DPEHPK3PXP",
        },
        fieldTypes: { otp: "mfa" },
      },
    })
  ).result;
  const shown = (await c.call("record.present", { id })).result;
  assert.equal(shown.revision, saved.revision);
  assert.equal(shown.item.id.toLowerCase(), id);
  const fields = Object.fromEntries(shown.fields.map((f) => [f.key, f]));
  assert.equal(fields.username.value, "synthetic-user");
  assert.equal(fields.password.concealed, true);
  assert.equal(fields.password.value, undefined);
  assert.equal(fields.otp.concealed, true);
  assert.equal(fields.otp.value, undefined);
  assert.ok(!JSON.stringify(shown).includes("JBSWY"));
  assert.equal(
    (await c.call("record.present", { id, reveal: true })).error.data.code,
    "invalidInput"
  );
  await c.call("session.lock");
  assert.equal(
    (await c.call("record.present", { id })).error.data.code,
    "authenticationRequired"
  );
  await c.close();
  assert.equal(c.stderr(), "");
});

test("draft validation and OTP parsing require an owner session and do not persist", async (t) => {
  const c = client();
  t.after(() => c.child.kill());
  assert.equal(
    (await c.call("record.validate", { record })).error.data.code,
    "authenticationRequired"
  );
  assert.equal(
    (
      await c.call("totp.parse", {
        uri: "otpauth://totp/Synthetic?secret=JBSWY3DPEHPK3PXP",
      })
    ).error.data.code,
    "authenticationRequired"
  );
  await c.call("session.unlock");
  const before = (await c.call("record.list")).result;
  const validation = (await c.call("record.validate", { record })).result;
  assert.equal(validation.valid, true);
  assert.match(validation.id, uuidText);
  const parsed = (
    await c.call("totp.parse", {
      uri: "otpauth://totp/Synthetic:owner?secret=JBSWY3DPEHPK3PXP&issuer=Synthetic&algorithm=SHA256&digits=8&period=60",
    })
  ).result;
  assert.equal(parsed.item.fields.value, "JBSWY3DPEHPK3PXP");
  assert.equal(parsed.item.fields.algorithm, "SHA256");
  assert.equal(parsed.item.fields.digits, "8");
  assert.equal(parsed.item.fields.period, "60");
  const invalid = await c.call("totp.parse", {
    uri: "otpauth://totp/Synthetic?secret=synthetic-invalid-secret",
  });
  assert.equal(invalid.error.data.mayHaveCommitted, false);
  assert.ok(!JSON.stringify(invalid).includes("synthetic-invalid-secret"));
  assert.deepEqual((await c.call("record.list")).result, before);
  const saved = (await c.call("record.create", { id: validation.id, record }))
    .result;
  assert.equal(saved.item.summary.id.toLowerCase(), validation.id);
  await c.close();
  assert.equal(c.stderr(), "");
});

test("owner validates selected mnemonic formats without rewriting opaque wallet material", {
  timeout: 10_000,
}, async (t) => {
  const c = client();
  t.after(() => c.child.kill());
  await c.call("initialize");
  await c.call("session.unlock");
  const [phrase] = JSON.parse(
    readFileSync(
      new URL("./Fixtures/wallet/bip39-english.json", import.meta.url)
    )
  ).mnemonics;
  const wallet = (value) => ({
    version: 2,
    label: "Synthetic public mnemonic vector",
    category: "wallet-recovery",
    fields: { recoveryPhrase: value, phraseFormat: "bip39-english" },
    fieldTypes: { recoveryPhrase: "password", phraseFormat: "plaintext" },
  });
  const valid = await c.call("record.validate", { record: wallet(phrase) });
  assert.equal(valid.result.valid, true);
  assert.equal(JSON.stringify(valid).includes(phrase), false);
  const bad = await c.call("record.create", {
    id: randomUUID(),
    record: wallet(phrase.toUpperCase()),
  });
  assert.equal(bad.error.data.code, "invalidInput");
  assert.equal(JSON.stringify(bad).includes(phrase.toUpperCase()), false);
  assert.deepEqual((await c.call("record.list")).result, []);
  const opaque = wallet("  e\u0301 synthetic opaque\n");
  opaque.fields.phraseFormat = "opaque";
  const id = randomUUID(),
    saved = (await c.call("record.create", { id, record: opaque })).result;
  assert.equal(saved.item.fields.recoveryPhrase, opaque.fields.recoveryPhrase);
  assert.equal(
    (await c.call("record.get", { id })).result.item.fields.recoveryPhrase,
    opaque.fields.recoveryPhrase
  );
  await c.call("session.lock");
  assert.equal(
    (await c.call("record.get", { id })).error.data.code,
    "authenticationRequired"
  );
  assert.equal(c.stderr(), "");
  await c.close();
});

test("oversized owner selectors and stored enum values fail without stalling or mutating", {
  timeout: 10_000,
}, async (t) => {
  const c = client();
  t.after(() => c.child.kill());
  await c.call("initialize");
  await c.call("session.unlock");
  const long = `x${"\u0315".repeat(100_000)}${"\u0300".repeat(100_000)}`;
  const sample = {
    version: 2,
    label: "Synthetic",
    category: "secure-note",
    fields: { value: "synthetic" },
    fieldTypes: { value: "password" },
  };
  const grant = {
    agent: "synthetic",
    itemIDs: ["00000000-0000-0000-0000-000000000042"],
    fields: ["value"],
    ttlSeconds: 60,
  };
  const stored = {
    version: 1,
    id: randomUUID(),
    agent: "synthetic",
    itemIDs: grant.itemIDs,
    fields: [long],
    issuedAt: "2026-01-01T00:00:00Z",
    expiresAt: "2026-01-01T01:00:00Z",
  };
  const cases = [
    ["generate", { kind: long }],
    ["totp.decodeQR", { path: long }],
    ["totp.decodeQR", { path: `/${long}` }],
    [
      "import.preview",
      { format: long, csv: "title,password\nSynthetic,synthetic\n" },
    ],
    ["record.search", { query: "", category: long }],
    [
      "totp.import",
      { uri: "synthetic", label: "Synthetic", storagePolicy: long },
    ],
    ...["category", "storagePolicy"].map((key) => [
      "record.validate",
      { record: { ...sample, [key]: long } },
    ]),
    ["record.validate", { record: { ...sample, fieldTypes: { value: long } } }],
    [
      "record.validate",
      {
        record: {
          version: 1,
          label: "Synthetic",
          category: "wifi",
          fields: {
            ssid: "Synthetic",
            authentication: long,
            password: "synthetic-pass",
          },
        },
      },
    ],
    ...["audience", "lifetime", "approval"].map((key) => [
      "grant.create",
      { ...grant, [key]: long },
    ]),
    ["grant.create", { ...grant, fields: [long] }],
    [
      "grant.replaceForItem",
      { id: grant.itemIDs[0], expected: [stored], desired: [] },
    ],
    [
      "grant.replaceForItem",
      {
        id: grant.itemIDs[0],
        expected: [{ ...stored, fields: ["value"], agent: long }],
        desired: [],
      },
    ],
  ];
  for (const [method, params] of cases) {
    const response = await c.call(method, params);
    assert.equal(response.error?.data.code, "invalidInput", method);
    assert.equal(JSON.stringify(response).includes("\u0315"), false);
  }
  assert.deepEqual((await c.call("record.list")).result, []);
  assert.deepEqual((await c.call("grant.list")).result, []);
  const id = randomUUID(),
    saved = (await c.call("record.create", { id, record: sample })).result;
  for (const [params, code] of [
    [
      { id, field: "value", expectedRevision: saved.revision + long },
      "conflict",
    ],
    [{ id, field: long, expectedRevision: saved.revision }, "invalidInput"],
  ]) {
    const response = await c.call("field.copy", params);
    assert.equal(response.error?.data.code, code);
    assert.equal(JSON.stringify(response).includes("\u0315"), false);
    assert.equal(response.result, undefined);
  }
  assert.equal(
    (await c.call("record.get", { id })).result.revision,
    saved.revision
  );
  await c.call("session.lock");
  assert.equal(c.stderr(), "");
  await c.close();
});
