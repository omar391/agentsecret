import { createHmac } from "node:crypto";
import { AuditLog } from "../cli/daemon/ledger";
import assert from "node:assert/strict";
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Readable } from "node:stream";
import { test, type TestContext } from "node:test";
import { runDaemonCommand } from "../cli/daemon/commands";
import type { Transport } from "../protocol/bitwarden";
// @ts-expect-error plain JavaScript fixture
import { ACCESS_TOKEN, fakeBitwarden } from "./bitwarden-fake.mjs";
import {
  fakeBws,
  granted,
  KEY,
  OTHER_SECRET_ID,
  REQUEST,
  rig,
  SECRET_ID,
  send,
} from "./daemon-helpers";

const OLD = "SYNTHETIC-old-data";
const NEW = "SYNTHETIC-replacement";
const NAME = "refresh";
const REQUEST_UPDATE = {
  name: NAME,
  kind: "update",
  fields: { secretId: SECRET_ID },
  perDay: 10,
  days: 90,
};
const success = (previousKept = true) => ({ updated: true, previousKept });

async function world(t: TestContext, options = {}) {
  const r = await rig();
  t.after(() => r.close());
  const fake = fakeBitwarden({
    secretId: SECRET_ID,
    names: ["ci", "other"],
    ...options,
  });
  const record = fake.seed("youtube-oauth", OLD, "notes unchanged");
  writeFileSync(join(r.options.configDir, "bws-token"), ACCESS_TOKEN);
  r.options.bws = fakeBws(r.folder, ACCESS_TOKEN);
  r.options.peerUid = () => r.options.ownerUid;
  r.options.fetch = (url, init) => fake.fetch(url, init);
  r.restart();
  const propose = (change = {}) =>
    r.daemon.grants.propose({ ...REQUEST_UPDATE, ...change });
  const approve = async (id: string) => {
    const headers = { host: new URL(r.origin).host, origin: r.origin };
    const path = "/api/grant/" + id;
    const view = JSON.parse(
      (await send(r.pagePort, path, { method: "GET", headers })).body,
    );
    const signed = r.passkey.sign(
      { id, text: view.text },
      { origin: r.origin, challenge: view.challenge },
    );
    const response = await send(r.pagePort, path, {
      headers,
      body: JSON.stringify(signed),
    });
    if (response.status !== 200)
      throw new Error(JSON.parse(response.body).error);
    return view.text as string;
  };
  const allow = async (change = {}) => approve((await propose(change)).id);
  const update = (value = NEW, change = {}) =>
    r.daemon.command({
      command: "secret.update",
      name: NAME,
      value,
      ...change,
    });
  const puts = () =>
    fake.requests.filter((q: { method: string }) => q.method === "PUT").length;
  const state = () =>
    JSON.parse(readFileSync(join(r.options.stateDir, "updates.json"), "utf8"))[
      r.daemon.grants.active(NAME).id
    ];
  const intercept = (fetch: Transport) => {
    fake.fetch = fetch;
  };
  return {
    r,
    fake,
    record,
    propose,
    approve,
    allow,
    update,
    puts,
    state,
    intercept,
  };
}

test("the signed update page, caps, token isolation and revision survive a restart", async (t) => {
  const { r, propose, allow, record, fake } = await world(t);
  await assert.rejects(propose({ perDay: 11 }), /daily_limit_invalid/);
  await assert.rejects(propose({ days: 91 }), /days_invalid/);
  await assert.rejects(
    propose({ fields: { secretId: SECRET_ID, revision: "forged" } }),
    /fields_invalid/,
  );
  assert.deepEqual(fake.requests, []);
  const text = await allow();
  const g = r.daemon.grants.active(NAME);
  assert.equal(
    text,
    [
      "AgentSecret grant",
      "Name: refresh",
      "Allow: replace the value of one stored secret. This grant never shows the value.",
      `Secret: "youtube-oauth" (${SECRET_ID})`,
      "Any program running as you can store a value of its own choice, without asking again.",
      "Stops if anyone else changes the secret.",
      "Old value: in Bitwarden's history now. 10 later changes can remove it",
      "Daily limit: 10 calls",
      "Expires: " + new Date(r.clock.value + 90 * 86400000).toISOString(),
      "Request: " + g.id,
    ].join("\n"),
  );
  r.restart();
  assert.equal(
    r.daemon.grants.active(NAME).fields.revision,
    record.revisionDate,
  );
  assert.deepEqual(readdirSync(r.options.clientDir), []);
  assert.throws(() => r.daemon.localToken(NAME), /token_refused/);
  assert.doesNotMatch(
    JSON.stringify(await r.daemon.command({ command: "grant.list" })),
    /tokenFile/,
  );
  const file = join(r.options.stateDir, "grants.json");
  writeFileSync(
    file,
    readFileSync(file, "utf8").replace(
      record.revisionDate,
      "2030-01-01T00:00:00Z",
    ),
  );
  r.restart();
  assert.throws(() => r.daemon.grants.active(NAME), /grant_unknown/);
});

test("CLI uses stdin or a hidden prompt, preserves metadata and keeps values out of files, argv, logs and errors", async (t) => {
  const { r, record, fake, approve, puts } = await world(t);
  const dir = mkdtempSync(join(tmpdir(), "as-"));
  const socket = join(dir, "c.sock");
  const server = createServer((peer) => r.daemon.control(peer));
  await new Promise<void>((resolve) => server.listen(socket, resolve));
  t.after(() => {
    server.close();
    rmSync(dir, { recursive: true, force: true });
  });
  const lines: string[] = [];
  let approval: Promise<string> | undefined;
  for (const method of ["log", "error"] as const)
    t.mock.method(console, method, (line: string) => {
      lines.push(line);
      const id = /\/grant\/([a-f0-9]{32})/.exec(line)?.[1];
      if (id) approval = approve(id);
    });
  const { key, note, projectIds } = record;
  await runDaemonCommand(
    [
      "grant-update",
      "--name",
      NAME,
      "--secret",
      SECRET_ID,
      "--per-day",
      "10",
      "--days",
      "90",
    ],
    async () => assert.fail(),
    socket,
  );
  await approval;
  assert.doesNotMatch(lines.join(" "), /Base URL|API key/);
  const args = ["update-secret", "--name", NAME];
  const pipe = (text: string) =>
    runDaemonCommand(
      args,
      async () => assert.fail(),
      socket,
      Readable.from([Buffer.from(text)]),
    );
  const value = "\ufeff \n" + NEW + "世界\n";
  await pipe(value);
  assert.deepEqual(JSON.parse(lines.at(-1)!), success());
  assert.equal(record.plain.value, value);
  assert.deepEqual(
    [record.key, record.note, record.projectIds],
    [key, note, projectIds],
  );
  assert.equal(record.plain.key, "youtube-oauth");
  assert.equal(record.plain.note, "notes unchanged");
  assert.equal(existsSync(join(r.folder, "bws-runs")), false);
  await runDaemonCommand(args, async () => NEW, socket, {
    isTTY: true,
  } as NodeJS.ReadStream);
  assert.equal(record.plain.value, NEW);
  await pipe("\u0001".repeat(8192));
  assert.equal(record.plain.value.length, 8192);
  for (const extra of [[NEW], ["--value", NEW], ["--value=" + NEW]]) {
    await assert.rejects(
      runDaemonCommand([...args, ...extra], async () => assert.fail(), socket),
      (e: Error) => e.message.startsWith("Usage:") && !e.message.includes(NEW),
    );
  }
  assert.equal(puts(), 3);
  fake.edit(record, "outside");
  await assert.rejects(pipe(NEW), /^Error: secret_changed_elsewhere$/);
  assert.match(lines.join(" "), /new grant/);
  const seen = [
    ...lines,
    ...args,
    ...process.argv,
    JSON.stringify(fake.requests),
    JSON.stringify(await r.daemon.command({ command: "audit" })),
  ];
  for (const file of readdirSync(r.options.stateDir, {
    withFileTypes: true,
    recursive: true,
  }))
    if (file.isFile())
      seen.push(readFileSync(join(file.parentPath, file.name), "utf8"));
  for (const text of seen)
    for (const secret of [OLD, NEW]) assert.ok(!text.includes(secret));
  assert.match(seen.join(" "), /secret_updated/);
  assert.match(seen.join(" "), /update_refused/);
});

for (const mode of ["on", "off", "missing", "unreadable"]) {
  test(
    "previousKept checks the current value before writing, history " + mode,
    async (t) => {
      const { fake, record, allow, update, puts } = await world(t, {
        history: mode !== "off",
      });
      if (mode === "missing") fake.edit(record, "changed");
      const text = await allow();
      if (mode === "missing") record.versions.pop();
      if (mode === "unreadable") record.versions[0].value = "broken";
      if (mode === "off") assert.match(text, /Old value: may be lost for good/);
      const expected = success(mode === "on");
      assert.deepEqual(await update(), expected);
      assert.deepEqual(await update(), expected);
      assert.equal(puts(), 1);
    },
  );
}

for (const when of ["after", "before", "late", "read-back lost"]) {
  test(
    "lost PUT reply (" + when + ") and same-value retry across restart",
    async (t) => {
      const { r, record, fake, allow, update, state, puts, intercept } =
        await world(t);
      record.versions.length = 0;
      await allow();
      const real: Transport = fake.fetch;
      let delivery: (() => Promise<Response>) | undefined;
      let reads = 0;
      intercept(async (url, init) => {
        if (init.method === "PUT") {
          assert.match(state().pending, /^[a-f0-9]{64}$/);
          delivery = () => real(url, init);
          if (when === "after" || when === "read-back lost") await delivery();
          throw new Error(NEW);
        }
        if (delivery && url.endsWith(SECRET_ID)) {
          reads++;
          if (when === "read-back lost") throw new Error(NEW);
        }
        return real(url, init);
      });
      if (when === "after") assert.deepEqual(await update(), success(false));
      else {
        await assert.rejects(update(), /^Error: save_outcome_unknown$/);
        assert.ok(state().pending);
      }
      assert.equal(reads, 1);
      r.restart();
      intercept(real);
      if (when === "late") await delivery!();
      assert.deepEqual(await update(), success(false));
      assert.equal(record.plain.value, NEW);
      assert.equal(state().revision, record.revisionDate);
      assert.equal(state().pending, undefined);
      assert.equal(puts(), 1);
    },
  );
}

test("attack: a web edit stops even an equal guess, refused attempts count across restarts", async (t) => {
  const { r, fake, record, allow, update, puts } = await world(t);
  await allow({ perDay: 3 });
  await update();
  fake.edit(record, "external");
  await assert.rejects(update("guess"), /secret_changed_elsewhere/);
  r.restart();
  await assert.rejects(update("external"), /secret_changed_elsewhere/);
  await assert.rejects(update("guess"), /daily_limit_reached/);
  assert.equal(puts(), 1);
  assert.equal(record.plain.value, "external");
});

test("attack: wrong ID, grant name, class, kind or key shape never reaches PUT", async (t) => {
  const { r, allow, update, propose, approve, puts, record, fake } =
    await world(t);
  const ai = await r.daemon.grants.propose(REQUEST);
  await allow();
  await assert.rejects(approve(ai.id), /secret_class_conflict/);
  await assert.rejects(
    r.daemon.grants.propose(REQUEST),
    /secret_class_conflict/,
  );
  await assert.rejects(
    update(NEW, { secretId: OTHER_SECRET_ID }),
    /fields_invalid/,
  );
  await assert.rejects(update(NEW, { name: "other" }), /grant_unknown/);
  for (const value of [KEY, JSON.stringify({ key: KEY })])
    await assert.rejects(update(value), /secret_looks_like_ai_key/);
  for (const value of ["", "\0", "界".repeat(3000)])
    await assert.rejects(update(value), /secret_value_unusable/);
  assert.equal(r.daemon.usage.today(r.daemon.grants.active(NAME).id), 0);
  fake.edit(record, JSON.stringify({ key: KEY }));
  await assert.rejects(update(), /secret_looks_like_ai_key/);
  await assert.rejects(propose({ name: "again" }), /secret_looks_like_ai_key/);
  assert.equal(puts(), 0);
});

test("attack: proxy approval wins the race and continues to block updates after revocation and expiry", async (t) => {
  const { r, propose, approve, update, puts } = await world(t);
  const waiting = await propose();
  await granted(r);
  await assert.rejects(approve(waiting.id), /secret_class_conflict/);
  await assert.rejects(update(NEW, { name: "main" }), /grant_unknown/);
  for (const step of ["live", "revoked", "expired"]) {
    if (step === "revoked") r.daemon.grants.revoke("main");
    if (step === "expired") {
      await granted(r);
      r.clock.value += 31 * 86400000;
    }
    r.restart();
    await assert.rejects(propose(), /secret_class_conflict/);
  }
  assert.equal(puts(), 0);
});

for (const during of ["details", "history"]) {
  test("attack: two updates and revocation during " + during, async (t) => {
    const { r, fake, allow, update, puts, intercept } = await world(t);
    await allow();
    const real: Transport = fake.fetch;
    const started = Promise.withResolvers<void>(),
      resume = Promise.withResolvers<void>();
    intercept(async (url, init) => {
      if (url.endsWith(during === "details" ? SECRET_ID : "/versions")) {
        started.resolve();
        await resume.promise;
      }
      return real(url, init);
    });
    const waiting = update();
    await started.promise;
    await assert.rejects(update(), /vault_busy/);
    r.daemon.grants.revoke(NAME);
    resume.resolve();
    await assert.rejects(waiting, /grant_unknown/);
    assert.equal(puts(), 0);
  });
}

test("read-only accounts and missing or multiple projects cannot write", async (t) => {
  const { fake, record, allow, update, puts } = await world(t, {
    write: false,
  });
  await allow();
  await assert.rejects(update(), /vault_account_read_only/);
  record.write = true;
  for (const ids of [[], fake.projects.map((p: { id: string }) => p.id)]) {
    record.projectIds = ids;
    await assert.rejects(update(), /vault_reply_invalid/);
  }
  assert.equal(puts(), 0);
});

test("a 404 clears pending only after seeing the unchanged revision", async (t) => {
  const { fake, allow, update, state, puts } = await world(t, {
    refuse: "update",
    status: 404,
  });
  await allow();
  await assert.rejects(update(), /vault_write_refused/);
  assert.equal(puts(), 1);
  assert.equal(fake.requests.at(-1).method, "GET");
  assert.ok(fake.requests.at(-1).url.endsWith(SECRET_ID));
  assert.equal(state().pending, undefined);
});

test("attack: class checks precede reads and pending writes need intact state", async (t) => {
  const { r, allow, update, fake, puts } = await world(t);
  await allow();
  const { stateDir } = r.options;
  const file = join(stateDir, "secret-classes.json");
  const saved = readFileSync(file);
  writeFileSync(file, JSON.stringify({ [SECRET_ID]: "proxy" }));
  r.restart();
  const count = fake.requests.length;
  await assert.rejects(update(), /secret_class_conflict/);
  assert.equal(fake.requests.length, count);
  writeFileSync(file, saved);
  writeFileSync(join(stateDir, "updates.json"), "{");
  assert.throws(r.restart, /updates_file_damaged/);
  assert.equal(puts(), 0);
});

test("attack: an exhausted read budget cannot leave an unchecked PUT", async (t) => {
  const { r, allow, update, puts, record } = await world(t);
  await allow();
  for (let i = 0; i < 8; i++) await update(OLD);
  await assert.rejects(update(), /too_many_requests/);
  assert.equal(puts(), 0);
  r.clock.value += 60_000;
  await update();
  assert.equal(record.plain.value, NEW);
  assert.equal(puts(), 1);
});

test("a vault outage before the comparison counts and leaves the record alone", async (t) => {
  const { allow, update, puts, intercept } = await world(t);
  await allow({ perDay: 1 });
  intercept(async () => {
    throw new Error(OLD);
  });
  await assert.rejects(update(), /^Error: vault_unavailable$/);
  await assert.rejects(update(), /^Error: daily_limit_reached$/);
  assert.equal(puts(), 0);
});

test("even a correctly derived update token is refused by the proxy", async (t) => {
  const { r, allow } = await world(t);
  const key = Buffer.alloc(32, 42);
  writeFileSync(join(r.options.stateDir, "local-token-key"), key);
  r.restart();
  await allow();
  const token = createHmac("sha256", key)
    .update(r.daemon.grants.active(NAME).id)
    .digest("hex");
  const result = await send(r.proxyPort, "/v1/chat/completions", {
    headers: { "x-api-key": "aslocal-" + token },
  });
  assert.equal(JSON.parse(result.body).error.type, "token_refused");
});

test("Bitwarden forgets the old version on the tenth subsequent change", async (t) => {
  const { fake, record, allow, update } = await world(t);
  const oldest = record.versions[0];
  await allow();
  assert.deepEqual(await update(), success());
  for (let i = 2; i <= 9; i++) fake.edit(record, String(i));
  assert.ok(record.versions.includes(oldest));
  fake.edit(record, "10");
  assert.equal(record.versions.length, 10);
  assert.ok(!record.versions.includes(oldest));
});

test("audit failure cannot change either update outcome", async (t) => {
  const { allow, update, record } = await world(t);
  await allow();
  t.mock.method(AuditLog.prototype, "write", () => {
    throw new Error("offline");
  });
  assert.deepEqual(await update(), success());
  assert.equal(record.plain.value, NEW);
  await assert.rejects(update(KEY), /^Error: secret_looks_like_ai_key$/);
});

test("JSON escapes cannot hide AI keys in string leaves", async (t) => {
  const { allow, update, puts } = await world(t);
  await allow();
  for (const value of [
    JSON.stringify({ nested: ["\n" + KEY] }),
    JSON.stringify(KEY).replace("s", "\\u0073"),
  ])
    await assert.rejects(update(value), /secret_looks_like_ai_key/);
  assert.equal(puts(), 0);
});

test("update state drops dead grants without dropping live revisions", async (t) => {
  const { r, allow, update, state } = await world(t);
  await allow();
  await update();
  const saved = state();
  const file = join(r.options.stateDir, "updates.json");
  r.restart();
  assert.deepEqual(state(), saved);
  r.daemon.grants.revoke(NAME);
  r.restart();
  assert.deepEqual(JSON.parse(readFileSync(file, "utf8")), {});
});

test("revoke and approve finish when dead update state cannot be saved", async (t) => {
  const { r, allow, update } = await world(t);
  const file = join(r.options.stateDir, "updates.json");
  const block = () => {
    rmSync(file, { recursive: true, force: true });
    mkdirSync(file);
  };
  await allow();
  await update();
  block();
  const forget = t.mock.method(r.daemon.vault, "forget");
  assert.deepEqual(
    await r.daemon.command({ command: "grant.revoke", name: NAME }),
    { revoked: NAME },
  );
  assert.equal(forget.mock.callCount(), 1);
  assert.match(
    JSON.stringify(await r.daemon.command({ command: "audit" })),
    /grant_revoked/,
  );
  rmSync(file, { recursive: true });
  await allow();
  await update(OLD);
  r.clock.value += 91 * 86400000;
  block();
  await allow();
  assert.ok(r.daemon.grants.active(NAME));
});

test("startup continues when dead update state cannot be saved", async (t) => {
  const { r, allow, update } = await world(t);
  await allow();
  await update();
  r.clock.value += 91 * 86400000;
  const { stateDir } = r.options;
  chmodSync(stateDir, 0o500);
  try {
    r.restart();
  } finally {
    chmodSync(stateDir, 0o700);
  }
});

test("a start without a readable passkey keeps update state", async (t) => {
  const { r, allow, update, state } = await world(t);
  await allow();
  await update();
  const saved = state();
  const passkey = join(r.options.configDir, "passkey.json");
  const enrolled = readFileSync(passkey);
  for (const damage of [
    () => writeFileSync(passkey, "{"),
    () => rmSync(passkey),
  ]) {
    damage();
    r.restart();
    writeFileSync(passkey, enrolled);
    r.restart();
    assert.deepEqual(state(), saved);
  }
});

test("a PUT timeout after delivery leaves read-back a fresh deadline", async (t) => {
  const { fake, allow, update, intercept } = await world(t);
  await allow();
  const real: Transport = fake.fetch;
  const deadline = new AbortController();
  t.mock.method(AbortSignal, "timeout", (ms: number) =>
    ms === 35000 ? deadline.signal : new AbortController().signal,
  );
  intercept(async (url, init) => {
    init.signal?.throwIfAborted();
    const reply = await real(url, init);
    if (init.method === "PUT") {
      deadline.abort();
      init.signal!.throwIfAborted();
    }
    return reply;
  });
  assert.deepEqual(await update(), success());
  assert.ok(deadline.signal.aborted);
});

test("a 404 with an outside edit leaves the outcome unknown", async (t) => {
  const { fake, record, allow, update, state, intercept } = await world(t, {
    refuse: "update",
    status: 404,
  });
  await allow();
  const real: Transport = fake.fetch;
  intercept(async (url, init) => {
    if (init.method === "PUT") fake.edit(record, "outside");
    return real(url, init);
  });
  await assert.rejects(update(), /save_outcome_unknown/);
  assert.ok(state().pending);
});
