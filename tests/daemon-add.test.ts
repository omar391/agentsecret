import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import { SecretClasses } from "../cli/daemon/classes";
import { add, callDaemon, runDaemonCommand } from "../cli/daemon/commands";
import { ARGS, INPUT, VALUE, page, printed, world } from "./daemon-add-fixture";
import {
  SECRET_ID,
  OTHER_SECRET_ID,
  send,
  entryPage,
  granted,
} from "./daemon-helpers";
import { fixture } from "./worker-fixture";

test("add opens a masked page, stores once and proposes a separate grant without leaking the entry", async (t) => {
  const w = await world(t);
  const said = printed(t);
  let opened = "";
  const cli = add(ARGS, w.socket, (url) => {
    opened = url;
    return true;
  });
  const ticket = await w.received;
  assert.equal(opened, w.r.origin + "/add/" + ticket);
  assert.ok(said().includes(opened));
  assert.deepEqual(JSON.parse(w.commands.at(-1)!), {
    ...INPUT,
    ticket,
    command: "secret.add",
  });
  const html = await send(w.r.pagePort, new URL(opened).pathname, {
    method: "GET",
    headers: { host: new URL(opened).host },
  });
  assert.match(html.body, /type="password" autocomplete="off"/);
  const { request, sign } = page(w.r, ticket);
  const proof = await sign();
  for (const line of [
    "Name: fresh",
    "Class: proxy",
    "Provider: openai",
    "https://api.bitwarden.com",
    'Project: create "agentsecret"',
    "5 calls/day for 2 days",
    "Use: one time",
  ])
    assert.ok(proof.text.includes(line), line);
  assert.deepEqual(w.bws.names(), []);
  assert.equal(w.bws.secrets.length, 0);
  const browser = await entryPage(w.r, new URL(opened).pathname);
  // A slip on the page is caught before Touch ID and keeps the request open.
  for (const [typed, said] of [
    [" ", /Enter the secret/],
    ["short", /at least 8/],
    ["not one word", /no spaces/],
  ] as const) {
    browser.nodes.value.value = typed;
    await browser.nodes.go.onclick();
    assert.match(browser.nodes.say.textContent, said);
    assert.equal(browser.reply().result, undefined);
  }
  browser.nodes.value.value = " \t" + VALUE + "\r\n ";
  await browser.nodes.go.onclick();
  const reply = browser.reply();
  await cli;
  assert.equal(reply.result, "stored");
  assert.equal(browser.next(), "/grant/" + reply.grantId);
  assert.deepEqual(await request(proof), { error: "request_unknown" });
  assert.deepEqual(w.bws.names(), ["agentsecret"]);
  assert.equal(w.bws.secrets.length, 1);
  assert.equal(w.bws.secrets[0].plain.value, VALUE);
  assert.equal(w.bws.secrets[0].plain.key, "fresh");
  assert.deepEqual(w.r.daemon.grants.list(), []);
  const grant = w.r.daemon.grants.proposal(reply.grantId);
  w.r.daemon.grants.approve(
    grant.id,
    w.r.passkey.sign(grant, { origin: w.r.origin }),
  );
  assert.equal(w.r.daemon.grants.active("fresh").fields.secretId, SECRET_ID);
  assert.match(
    readFileSync(join(w.r.folder, "bws-argv"), "utf8"),
    /^secret get /,
  );
  const audit = await w.r.daemon.command({ command: "audit" });
  assert.match(JSON.stringify(audit), /"secret_added","grant":"fresh"/);
  w.clean(said(), html.body, reply, audit, opened);
});

test("add rejects blank and oversized input even with padding", async (t) => {
  const w = await world(t);
  for (const input of [" \t\r\n", VALUE.padEnd(8193)]) {
    const receipt = w.secretAdd();
    const reply = await w.request(await w.sign(input));
    assert.deepEqual(reply, { result: "secret_value_unusable" });
    assert.equal(await receipt, "secret_value_unusable");
    w.clean(reply);
  }
  assert.equal(w.bws.secrets.length, 0);
});

test("reject all terminal and socket value routes without echoing arguments", async (t) => {
  const w = await world(t);
  let read = false;
  for (const args of [
    [VALUE],
    ["--value", VALUE],
    ["--value=" + VALUE],
    ["--stdin"],
    ["--file", VALUE],
    ["--env", VALUE],
    ["--value-fd", "3"],
  ])
    await assert.rejects(
      runDaemonCommand(["add", ...ARGS, ...args], async () => {
        read = true;
        return VALUE;
      }),
      /^Error: add_invalid$/,
    );
  assert.equal(read, false);
  for (const change of [
    { value: VALUE },
    { class: "deposit" },
    { class: "cloudflare" },
    { file: VALUE },
    { ticket: "bad" },
  ])
    await assert.rejects(
      callDaemon("secret.add", { ...INPUT, ...change }, w.socket),
      /^Error: add_invalid$/,
    );
  for (const [change, code] of [
    [{ name: "../x" }, "name_invalid"],
    [{ perDay: 0 }, "daily_limit_invalid"],
    [{ days: 999 }, "days_invalid"],
    [{ provider: "evil" }, "provider_unknown"],
  ] as const)
    await assert.rejects(w.secretAdd(change), new RegExp(code));
  assert.deepEqual(w.bws.requests, []);
  const audit = await w.r.daemon.command({ command: "audit" });
  assert.ok(!JSON.stringify(audit).includes(VALUE));
});

test("select the exact writable project or create agentsecret alongside others", async (t) => {
  for (const names of [["other"], ["a", "b"], ["agentsecret", "b"]]) {
    const w = await world(t, { names });
    const receipt = w.secretAdd();
    const proof = await w.sign();
    const create = names.length === 2 && !names.includes("agentsecret");
    if (!create) assert.ok(proof.text.includes(w.bws.projects[0].id));
    await w.request(proof);
    assert.equal(await receipt, "stored");
    assert.deepEqual(w.bws.secrets[0].projectIds, [
      w.bws.projects[create ? 2 : 0].id,
    ]);
    assert.deepEqual(w.bws.names(), create ? [...names, "agentsecret"] : names);
  }
});

test("read-only accounts get the existing advice and no write", async (t) => {
  const w = await world(t, { names: ["ci"], write: false });
  const said = printed(t);
  await assert.rejects(
    add(ARGS, w.socket, () => false),
    /^Error: vault_account_read_only$/,
  );
  assert.match(said(), /Can read, write/);
  assert.equal(w.bws.secrets.length, 0);
});

test("fixed audited results for failures and ambiguous writes, with no retry", async (t) => {
  for (const [options, code, early] of [
    [{ refuse: "sign-in" }, "vault_token_rejected", true],
    [{ down: true }, "vault_provider_unavailable", true],
    [{ refuse: "sign-in", status: 503 }, "vault_provider_unavailable", true],
    [{ refuse: "project" }, "bitwarden_project_create_rejected", false],
    [{ refuse: "secret" }, "vault_write_refused", false],
    [{ refuse: "secret", status: 500 }, "save_outcome_unknown", false],
    [{ losesReadBack: true }, "save_outcome_unknown", false],
  ] as const) {
    const w = await world(t, options);
    const receipt = w.secretAdd();
    if (!early) {
      const proof = await w.sign();
      assert.deepEqual(await w.request(proof), { result: code });
      assert.deepEqual(await w.request(proof), { error: "request_unknown" });
    }
    assert.equal(await receipt, code);
    const audit = await w.r.daemon.command({ command: "audit" });
    assert.ok(JSON.stringify(audit).includes(code));
    assert.ok(
      w.bws.requests.filter((q: { url: string }) => q.url.endsWith("/secrets"))
        .length <= 1,
    );
    if ("losesReadBack" in options)
      assert.equal(
        JSON.parse(
          readFileSync(
            join(w.r.options.stateDir, "secret-classes.json"),
            "utf8",
          ),
        )[SECRET_ID],
        "proxy",
      );
    w.clean(audit);
  }
});

for (const scenario of [
  "cancel",
  "expiry",
  "restart",
  "name",
  "class",
  "value",
  "project",
  "origin",
  "unusable",
]) {
  test(
    "add cannot survive changed input or authority: " + scenario,
    async (t) => {
      const w = await world(t, { names: ["one"] });
      const receipt = w.secretAdd();
      const proof = await w.sign(
        scenario === "unusable" ? "two words" : VALUE,
        scenario === "origin" ? "https://wrong.invalid" : w.r.origin,
      );
      assert.deepEqual(await w.request(proof, "https://wrong.invalid"), {
        error: "origin_refused",
      });
      if (scenario === "cancel") await w.request({ cancel: true });
      if (scenario === "expiry") w.r.clock.tick = w.r.clock.value + 300000;
      if (scenario === "restart") w.r.restart();
      if (scenario === "name")
        proof.text = proof.text.replace("fresh", "other");
      if (scenario === "class")
        proof.text = proof.text.replace("proxy", "deposit");
      if (scenario === "value") proof.value += "x";
      if (scenario === "project") w.bws.projects[0].id = OTHER_SECRET_ID;
      await w.request(proof);
      if (scenario !== "restart")
        assert.match(
          String(await receipt),
          /^(add_invalid|add_refused|target_changed|cancelled|request_expired|secret_value_unusable)$/,
        );
      assert.deepEqual(await w.request(proof), { error: "request_unknown" });
      const next = w.secretAdd();
      await w.request(proof);
      assert.equal(await next, "add_invalid");
      assert.equal(w.bws.secrets.length, 0);
      w.clean();
    },
  );
}

test("add and deposit exclude one another even with the same ticket", async (t) => {
  const w = await fixture(t);
  const ticket = w.request.ticket;
  const start = () =>
    w.r.daemon.command({ command: "secret.add", ...INPUT, ticket });
  const first = w.start();
  assert.equal(await start(), "vault_busy");
  const addPage = page(w.r, ticket);
  assert.deepEqual(await addPage.request({ cancel: true }), {
    error: "request_unknown",
  });
  await w.post({ cancel: true });
  assert.equal(await first, "cancelled");
  const second = start();
  assert.equal(await w.start(), "worker_busy");
  assert.deepEqual(await w.post({ cancel: true }), {
    error: "request_unknown",
  });
  await addPage.request({ cancel: true });
  assert.equal(await second, "cancelled");
  assert.equal(w.writes().length, 0);
});

test("an in-flight save holds the slot, never repeats and keeps its final receipt", async (t) => {
  const w = await world(t);
  const entered = Promise.withResolvers<void>();
  const resume = Promise.withResolvers<void>();
  w.r.options.fetch = async (url, init) => {
    if (url.endsWith("/secrets")) {
      entered.resolve();
      await resume.promise;
    }
    return w.bws.fetch(url, init);
  };
  w.r.restart();
  const receipt = w.secretAdd();
  const proof = await w.sign();
  const first = w.request(proof);
  await entered.promise;
  assert.equal(await w.secretAdd(), "vault_busy");
  assert.deepEqual(await w.request(proof), { result: "request_unknown" });
  assert.deepEqual(await w.request({ cancel: true }), {
    result: "save_outcome_unknown",
  });
  resume.resolve();
  await first;
  assert.equal(await receipt, "stored");
  assert.equal(w.bws.secrets.length, 1);
});

test("three attempts per minute including failures", async (t) => {
  const w = await world(t);
  for (let i = 0; i < 3; i++) {
    const receipt = w.secretAdd();
    await w.request({ cancel: true });
    assert.equal(await receipt, "cancelled");
  }
  assert.equal(await w.secretAdd(), "too_many_requests");
  w.r.clock.value += 61000;
  const next = w.secretAdd();
  await w.request({ cancel: true });
  assert.equal(await next, "cancelled");
});

test("the open page clears an idle field on expiry", async (t) => {
  const w = await world(t);
  const receipt = w.secretAdd();
  const { nodes, expire } = await entryPage(w.r, "/add/" + INPUT.ticket);
  nodes.value.value = VALUE;
  w.r.clock.value += 300000;
  expire();
  assert.equal(nodes.value.value, "");
  assert.equal(nodes.go.hidden, true);
  assert.deepEqual(await w.request(), { error: "request_unknown" });
  assert.equal(await receipt, "request_expired");
  assert.equal(w.bws.secrets.length, 0);
});

test("stopping the CLI cancels a signed but unsubmitted add", async (t) => {
  const w = await world(t);
  const said = printed(t);
  const controller = new AbortController();
  const cli = add(ARGS, w.socket, () => true, controller.signal);
  const p = page(w.r, await w.received);
  const signed = await p.sign();
  controller.abort();
  await assert.rejects(cli, /save_outcome_unknown/);
  for (let i = 0; i < 10 && !(await p.request()).error; i++) {}
  assert.deepEqual(await p.request(signed), { error: "request_unknown" });
  assert.equal(w.bws.secrets.length, 0);
  w.clean(said());
});

test("cancelling during project creation stops the secret POST", async (t) => {
  const w = await world(t);
  const entered = Promise.withResolvers<void>();
  const resume = Promise.withResolvers<void>();
  w.r.options.fetch = async (url, init) => {
    if (url.endsWith("/projects") && init.method === "POST") {
      entered.resolve();
      await resume.promise;
    }
    return w.bws.fetch(url, init);
  };
  w.r.restart();
  const receipt = w.secretAdd();
  const first = w.request(await w.sign());
  await entered.promise;
  await w.request({ cancel: true });
  resume.resolve();
  assert.equal(await receipt, "cancelled");
  assert.deepEqual(await first, { result: "cancelled" });
  assert.equal(w.bws.secrets.length, 0);
});

test("the daemon gives fetch a one-use encrypted create body and disables redirects", async (t) => {
  const w = await world(t, { names: ["one"] });
  const posts: string[] = [];
  t.mock.method(globalThis, "fetch", async (url: string, init: RequestInit) => {
    if (url.endsWith("/secrets")) {
      assert.equal(init.redirect, "error");
      assert.ok(init.body instanceof ReadableStream);
      posts.push(await new Request(url, init).text());
      return new Response(VALUE, { status: 503 });
    }
    return w.bws.fetch(url, init);
  });
  w.r.options.fetch = undefined;
  w.r.restart();
  const receipt = w.secretAdd();
  await w.request(await w.sign());
  assert.equal(await receipt, "save_outcome_unknown");
  assert.equal(posts.length, 1);
  w.clean(posts);
});

test("a name granted during approval prevents even project creation", async (t) => {
  const w = await world(t);
  const receipt = w.secretAdd();
  const proof = await w.sign();
  await granted(w.r, { name: INPUT.name });
  assert.deepEqual(await w.request(proof), { result: "name_in_use" });
  assert.equal(await receipt, "name_in_use");
  assert.deepEqual(w.bws.names(), []);
  assert.equal(w.bws.secrets.length, 0);
});

test("a returned ID reserved for a Worker never becomes a proxy key", async (t) => {
  for (const reserved of ["cloudflare", "deposit"] as const) {
    const w = await world(t);
    const { stateDir } = w.r.options;
    new SecretClasses(stateDir).claim(SECRET_ID, reserved);
    w.r.restart();
    const receipt = w.secretAdd();
    const proof = await w.sign();
    assert.deepEqual(await w.request(proof), {
      result: "save_outcome_unknown",
    });
    assert.equal(await receipt, "save_outcome_unknown");
    assert.deepEqual(await w.request(proof), { error: "request_unknown" });
    assert.equal(w.bws.secrets.length, 1);
    new SecretClasses(stateDir).require(SECRET_ID, reserved);
    w.clean();
  }
});
