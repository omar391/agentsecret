import assert from "node:assert/strict";
import { proxyWarning } from "../cli/daemon/commands";
import {
  existsSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import {
  granted,
  KEY,
  REQUEST,
  SECRET_ID,
  listen,
  rig,
  send,
  VAULT_TOKEN,
  type Rig,
} from "./daemon-helpers";

const PATH = "/v1/chat/completions";
const auth = (token: string) => ({ authorization: `Bearer ${token}` });
const audit = (r: Rig) =>
  readFileSync(join(r.options.stateDir, "audit.jsonl"), "utf8");

test("a granted call gets the key added and only safe headers passed on", async () => {
  const r = await rig();
  try {
    const token = await granted(r);
    assert.equal(
      readFileSync(join(r.folder, "bws-tmpdir"), "utf8").trim(),
      join(r.options.stateDir, "tmp"),
    );
    assert.equal(
      readFileSync(join(r.options.clientDir, "main"), "utf8"),
      token,
    );
    for (const headers of [auth(token), { "x-api-key": token }]) {
      const reply = await send(r.proxyPort, PATH, {
        headers: { ...headers, cookie: "a=b", "x-forwarded-for": "1.2.3.4" },
        body: '{"q":1}',
      });
      assert.equal(reply.status, 200);
      assert.equal(reply.headers["x-internal"], undefined);
      const seen = r.seen.at(-1)!;
      assert.equal(seen.headers.authorization, `Bearer ${KEY}`);
      assert.equal(seen.body, '{"q":1}');
      assert.ok(!JSON.stringify(seen).includes(token));
      for (const name of ["cookie", "x-forwarded-for", "x-api-key"])
        assert.equal(seen.headers[name], undefined);
    }
  } finally {
    await r.close();
  }
});

test("attack: no token, a wrong token, a web page or a strange host gets nothing", async () => {
  const r = await rig();
  try {
    const good = auth(await granted(r));
    const cases: [string, Record<string, string>, number][] = [
      ["no token", {}, 401],
      ["wrong token", auth("0".repeat(64)), 401],
      ["empty token", { authorization: "Bearer " }, 401],
      ["web page", { ...good, origin: "https://example.com" }, 403],
      ["same-site page", { ...good, origin: r.origin }, 403],
      ["browser without origin", { ...good, "sec-fetch-mode": "no-cors" }, 403],
      ["other host", { ...good, host: `evil.example:${r.proxyPort}` }, 403],
      ["form post", { ...good, "content-type": "text/plain" }, 403],
    ];
    for (const [name, headers, status] of cases) {
      const reply = await send(r.proxyPort, PATH, { headers });
      assert.equal(reply.status, status, name);
      assert.equal(reply.headers["access-control-allow-origin"], undefined);
    }
    assert.equal(r.seen.length, 0);
  } finally {
    await r.close();
  }
});

test("attack: key-management and other non-model paths are refused", async () => {
  const r = await rig();
  try {
    const headers = auth(await granted(r));
    for (const path of [
      "/v1/organization/admin_api_keys",
      "/v1/files",
      "/v1/models",
      `${PATH}/`,
      `${PATH}?x=1`,
      `${PATH}/../files`,
      `/${PATH}`,
      "/v1/chat%2fcompletions",
      "http://evil.example/v1/chat/completions",
    ])
      assert.equal(
        (await send(r.proxyPort, path, { headers })).status,
        403,
        path,
      );
    for (const method of ["GET", "DELETE", "PUT"])
      assert.equal(
        (await send(r.proxyPort, PATH, { method, headers })).status,
        403,
        method,
      );
    assert.equal(r.seen.length, 0);
  } finally {
    await r.close();
  }
});

test("attack: parallel calls cannot pass the daily cap, nor can a restart or a clock set back", async () => {
  const r = await rig();
  try {
    const headers = auth(await granted(r));
    const replies = await Promise.all(
      Array.from({ length: 60 }, () => send(r.proxyPort, PATH, { headers })),
    );
    assert.equal(replies.filter((reply) => reply.status === 200).length, 10);
    assert.equal(replies.filter((reply) => reply.status === 429).length, 50);
    assert.equal(r.seen.length, 10);
    assert.equal(
      readFileSync(join(r.folder, "bws-runs"), "utf8").trim().split("\n")
        .length <= 2,
      true,
      "one vault read, not sixty",
    );
    r.restart();
    assert.equal((await send(r.proxyPort, PATH, { headers })).status, 429);
    r.clock.value -= 2 * 86_400_000;
    assert.equal((await send(r.proxyPort, PATH, { headers })).status, 429);
    r.clock.value += 3 * 86_400_000;
    assert.equal((await send(r.proxyPort, PATH, { headers })).status, 200);
  } finally {
    await r.close();
  }
});

test("attack: revoking and granting again under a new name does not mix up tokens or counts", async () => {
  const r = await rig();
  try {
    const first = await granted(r, { perDay: 1 });
    const second = await granted(r, { name: "second", perDay: 1 });
    assert.equal(
      (await send(r.proxyPort, PATH, { headers: auth(first) })).status,
      200,
    );
    assert.equal(
      (await send(r.proxyPort, PATH, { headers: auth(first) })).status,
      429,
    );
    assert.equal(
      (await send(r.proxyPort, PATH, { headers: auth(second) })).status,
      200,
    );
    await r.daemon.command({ command: "grant.revoke", name: "main" });
    assert.equal(
      (await send(r.proxyPort, PATH, { headers: auth(first) })).status,
      401,
    );
  } finally {
    await r.close();
  }
});

test("attack: a flood of refused calls cannot push real entries out of the audit log", async () => {
  const r = await rig();
  try {
    const token = await granted(r);
    await send(r.proxyPort, PATH, { headers: auth(token) });
    for (let i = 0; i < 100; i++)
      await send(r.proxyPort, PATH, { headers: auth("wrong") });
    assert.ok(audit(r).split("\n").length < 40);
    r.clock.value += 61_000;
    await send(r.proxyPort, PATH, { headers: auth("wrong") });
    assert.match(audit(r), /"dropped":80/);
  } finally {
    await r.close();
  }
});

test("if the count cannot be saved, the call is refused", async () => {
  const r = await rig();
  try {
    const headers = auth(await granted(r));
    r.daemon.usage.file = join(r.folder, "missing-folder/usage.json");
    assert.equal((await send(r.proxyPort, PATH, { headers })).status, 503);
    assert.equal(r.seen.length, 0);
  } finally {
    await r.close();
  }
});

test("attack: a provider that echoes the key does not get it to the caller", async () => {
  const r = await rig({
    provider: (_, response) => {
      response.writeHead(401, {
        "content-type": "text/plain",
        "x-request-id": KEY,
      });
      response.write(`bad key ${KEY.slice(0, 12)}`);
      setTimeout(() => response.end(`${KEY.slice(12)} sorry`), 30);
    },
  });
  try {
    let text = "";
    const reply = await send(r.proxyPort, PATH, {
      headers: auth(await granted(r)),
      onChunk: (chunk) => {
        text += chunk;
      },
    }).catch(() => null);
    assert.ok(!text.includes(KEY.slice(0, 12)), text);
    assert.ok(!JSON.stringify(reply?.headers ?? {}).includes(KEY));
    assert.match(audit(r), /key_echoed/);
  } finally {
    await r.close();
  }
});

test("the key and vault token are absent from errors, the audit log and every file but the vault token's own", async () => {
  const r = await rig();
  try {
    const token = await granted(r);
    await send(r.proxyPort, PATH, {
      headers: auth(token),
      body: '{"prompt":"PRIVATE-PROMPT"}',
    });
    r.daemon.vault.forget();
    writeFileSync(join(r.folder, "bws-broken"), "");
    const broken = await send(r.proxyPort, PATH, { headers: auth(token) });
    assert.equal(broken.status, 502);
    assert.equal(JSON.parse(broken.body).error.type, "vault_unavailable");
    const log = JSON.stringify(await r.daemon.command({ command: "audit" }));
    assert.match(log, /"ai_call"/);
    for (const folder of ["state", "client", "config"])
      for (const entry of readdirSync(join(r.folder, folder), {
        recursive: true,
        withFileTypes: true,
      })) {
        if (!entry.isFile() || entry.name === "bws-token") continue;
        const text = readFileSync(join(entry.parentPath, entry.name), "utf8");
        for (const secret of [KEY, VAULT_TOKEN, "PRIVATE-PROMPT"])
          assert.ok(!text.includes(secret), entry.name);
        if (entry.name === "audit.jsonl") assert.ok(!text.includes(token));
      }
    for (const secret of [KEY, VAULT_TOKEN, "PRIVATE-PROMPT", token])
      assert.ok(!(log + broken.body).includes(secret));
  } finally {
    await r.close();
  }
});

test("an unreachable or redirecting provider fails without following or leaking", async () => {
  let hits = 0;
  const other = await listen((_, response) => {
    hits++;
    response.end();
  });
  const r = await rig({
    provider: (_, response) => {
      response.writeHead(302, { location: `http://127.0.0.1:${other.port}/` });
      response.end();
    },
  });
  try {
    const headers = auth(await granted(r));
    const reply = await send(r.proxyPort, PATH, { headers });
    assert.equal(reply.status, 302);
    assert.equal(reply.headers.location, undefined);
    assert.equal(hits, 0);
    r.stopProvider();
    assert.equal(
      JSON.parse((await send(r.proxyPort, PATH, { headers })).body).error.type,
      "provider_unreachable",
    );
    // An update that points a provider elsewhere does not carry old approvals along.
    r.options.providers!.openai!.origin = "https://elsewhere.example";
    assert.equal(
      JSON.parse((await send(r.proxyPort, PATH, { headers })).body).error.type,
      "path_refused",
    );
  } finally {
    other.server.close();
    await r.close();
  }
});

test("attack: odd provider statuses neither hang the caller nor stop the daemon", async () => {
  let status = "";
  const r = await rig({
    provider: (_, response) =>
      void response.socket!.end(
        `HTTP/1.1 ${status} X\r\n${status === "101" ? "Upgrade: x\r\nConnection: upgrade\r\n" : "Content-Length: 2\r\n"}\r\nhi`,
      ),
  });
  const crashes: unknown[] = [];
  const crash = (error: unknown) => crashes.push(error);
  process.on("uncaughtException", crash);
  try {
    const headers = auth(await granted(r));
    for (status of ["101", "099", "999"]) {
      const reply = await Promise.race([
        send(r.proxyPort, PATH, { headers }),
        new Promise<null>((resolve) => setTimeout(() => resolve(null), 2000)),
      ]);
      assert.equal(reply?.status, 502, status);
    }
    assert.deepEqual(crashes, []);
  } finally {
    process.off("uncaughtException", crash);
    await r.close();
  }
});

test("a cached key outlives a new request and a vault outage, but not a revoke", async () => {
  const r = await rig();
  const runs = () =>
    readFileSync(join(r.folder, "bws-runs"), "utf8").trim().split("\n").length;
  const status = async (token: string) =>
    (await send(r.proxyPort, PATH, { headers: auth(token) })).status;
  try {
    const token = await granted(r);
    assert.equal(await status(token), 200);
    const before = runs();
    await r.daemon.command({
      command: "grant.propose",
      ...REQUEST,
      name: "other",
    });
    assert.equal(await status(token), 200);
    assert.equal(
      runs(),
      before + 1,
      "the request read the vault, the call did not",
    );
    writeFileSync(join(r.folder, "bws-broken"), "");
    r.clock.value += 11 * 60_000;
    for (let i = 0; i < 3; i++) assert.equal(await status(token), 200);
    assert.equal(runs(), before + 2, "one failed read, then a pause");
    rmSync(join(r.folder, "bws-broken"));
    // A read that is still running when a grant is revoked must not put the key back.
    writeFileSync(join(r.folder, "bws-slow"), "");
    r.clock.value += 60_000;
    r.daemon.vault.forget();
    const reading = r.daemon.vault.value(SECRET_ID);
    await r.daemon.command({ command: "grant.revoke", name: "main" });
    await reading;
    const after = runs();
    await r.daemon.vault.value(SECRET_ID);
    assert.equal(runs(), after + 1);
  } finally {
    await r.close();
  }
});

test("attack: a key is refused an hour after its last good read, whatever the clock or the provider says", async () => {
  let status = 200;
  const r = await rig({
    provider: (_, response) => {
      response.writeHead(status, { "content-type": "application/json" });
      response.end("{}");
    },
  });
  const call = async (token: string) =>
    (await send(r.proxyPort, PATH, { headers: auth(token) })).status;
  const runs = () =>
    readFileSync(join(r.folder, "bws-runs"), "utf8").trim().split("\n").length;
  const minute = 60_000;
  try {
    const token = await granted(r, { perDay: 1000 });
    r.clock.tick = 0;
    assert.equal(await call(token), 200);
    writeFileSync(join(r.folder, "bws-broken"), "");
    // The provider's refusals ask for a new read, but do not make the old one look recent.
    status = 401;
    for (const at of [6, 20, 40, 59]) {
      r.clock.tick = at * minute;
      assert.equal(await call(token), 401, `${at} minutes`);
    }
    r.clock.value -= 20 * 86_400_000;
    r.clock.tick = 61 * minute;
    assert.equal(await call(token), 502, "set back");
    r.clock.tick += minute;
    assert.equal(await call(token), 502, "stays refused");
    rmSync(join(r.folder, "bws-broken"));
    status = 200;
    r.clock.tick += minute;
    assert.equal(await call(token), 200, "a good read brings it back");
    // Asleep: the settable clock moved on and the other did not.
    writeFileSync(join(r.folder, "bws-broken"), "");
    r.clock.value += 61 * minute;
    assert.equal(await call(token), 502, "after sleep");
    rmSync(join(r.folder, "bws-broken"));
    r.clock.tick += minute;
    assert.equal(await call(token), 200);
    status = 403;
    const before = runs();
    for (let i = 0; i < 50; i++) {
      r.clock.tick += 10_000;
      await call(token);
    }
    assert.ok(
      runs() - before <= 2,
      `${runs() - before} reads in 8 minutes of refusals`,
    );
  } finally {
    await r.close();
  }
});

test("streams pass through unbuffered with little added delay", async () => {
  const r = await rig({
    provider: async (_, response) => {
      response.writeHead(200, { "content-type": "text/event-stream" });
      for (let n = 0; n < 6; n++) {
        response.write(`data: ${n}\n\n`);
        await new Promise((resolve) => setTimeout(resolve, 60));
      }
      response.end();
    },
  });
  try {
    const headers = auth(await granted(r));
    const times: number[] = [];
    await send(r.proxyPort, PATH, {
      headers,
      onChunk: () => times.push(performance.now()),
    });
    assert.ok(times.length >= 5, `${times.length} pieces`);
    assert.ok(times.at(-1)! - times[0]! > 150);
  } finally {
    await r.close();
  }
  assert.equal(existsSync(r.folder), false);
});

test("Node fetch works, but browser requests and preflights never reach the provider", async (t) => {
  const r = await rig();
  t.after(() => r.close());
  const token = await granted(r);
  const good = auth(token);
  const cors = { ...good, "sec-fetch-mode": "cors" };
  const response = await fetch(`http://127.0.0.1:${r.proxyPort}${PATH}`, {
    method: "POST",
    headers: { ...good, "content-type": "application/json" },
    body: "{}",
  });
  assert.equal(response.status, 200);
  assert.deepEqual(await response.json(), { text: "fake reply" });
  assert.equal(r.seen.length, 1);
  for (const extra of [
    ...["cross-site", "same-origin", "none"].map((site) => ({
      "sec-fetch-site": site,
    })),
    { "sec-fetch-dest": "empty" },
    { "sec-fetch-user": "?1" },
    { "sec-fetch-x": "" },
    { origin: "null" },
    { origin: "" },
    ...["no-cors", "navigate", "same-origin", "cors, cors", "CORS", ""].map(
      (mode) => ({ "sec-fetch-mode": mode }),
    ),
  ] as Record<string, string>[]) {
    const reply = await send(r.proxyPort, PATH, {
      headers: { ...cors, ...extra },
    });
    assert.equal(reply.status, 403, JSON.stringify(extra));
    assert.equal(JSON.parse(reply.body).error.type, "browser_refused");
  }
  const preflight = await send(r.proxyPort, PATH, {
    method: "OPTIONS",
    headers: {
      origin: "https://example.com",
      "access-control-request-method": "POST",
      "access-control-request-headers": "authorization",
    },
  });
  assert.equal(preflight.status, 403);
  assert.ok(
    !Object.keys(preflight.headers).some((name) =>
      name.startsWith("access-control-"),
    ),
  );
  const cookie = `token=${token}`;
  for (const reply of [
    await send(r.proxyPort, PATH + "?" + cookie, {
      method: "GET",
      headers: { cookie },
    }),
    await send(r.proxyPort, PATH, {
      headers: { cookie, "content-type": "application/x-www-form-urlencoded" },
      body: cookie,
    }),
    await send(r.proxyPort, PATH, {
      headers: { cookie },
      body: JSON.stringify({ token }),
    }),
  ])
    assert.ok([401, 403].includes(reply.status));
  assert.equal(r.seen.length, 1);
});

test("grant warns by variable name only unless loopback is listed", () => {
  assert.equal(proxyWarning({}), undefined);
  for (const name of ["HTTP_PROXY", "http_proxy"]) {
    const env = { [name]: "http://user:private@example.com" };
    const warning = proxyWarning({ ...env, NO_PROXY: "localhost,127.0.0.10" })!;
    assert.ok(warning.includes(name));
    assert.doesNotMatch(warning, /private|example/);
    assert.equal(
      proxyWarning({ ...env, NO_PROXY: "localhost, 127.0.0.1" }),
      undefined,
    );
    assert.equal(proxyWarning({ ...env, no_proxy: "127.0.0.1" }), undefined);
  }
});
