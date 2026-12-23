import assert from "node:assert/strict";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import {
  closeEnrolment,
  expectPasskey,
  openEnrolment,
  readPasskey,
  savePasskey,
  takePasskey,
} from "../cli/daemon/enrolment";
import { checkCode } from "../cli/daemon/passkey";
import {
  granted,
  OTHER_SECRET_ID,
  REQUEST,
  rig,
  SECRET_ID,
  send,
  SoftwarePasskey,
  type Rig,
} from "./daemon-helpers";

const propose = (r: Rig, change = {}) =>
  r.daemon.command({
    command: "grant.propose",
    ...REQUEST,
    ...change,
  }) as Promise<{ id: string; text: string; url: string }>;
const approveOverHttp = (
  r: Rig,
  id: string,
  body: unknown,
  headers: Record<string, string> = {},
) =>
  send(r.pagePort, `/api/grant/${id}`, {
    headers: { host: new URL(r.origin).host, origin: r.origin, ...headers },
    body: JSON.stringify(body),
  });

test("the signed text names everything the grant allows", async () => {
  const r = await rig();
  try {
    const { text } = await propose(r);
    for (const part of [
      "Name: main",
      'Secret: "OPENAI_KEY"',
      SECRET_ID,
      "/v1/chat/completions",
      "http://127.0.0.1:",
      "Daily limit: 10 calls",
      "Expires: 20",
    ])
      assert.ok(text.includes(part), part);
  } finally {
    await r.close();
  }
});

test("attack: a grant without a genuine signature over its exact text is refused", async () => {
  const r = await rig();
  try {
    const { origin, passkey } = r;
    const cases: [
      string,
      string,
      (grant: { id: string; text: string }) => unknown,
    ][] = [
      [
        "altered text",
        "signed_text_differs",
        (g) => ({
          ...passkey.sign(g, { origin }),
          text: g.text.replace("10 calls", "9999 calls"),
        }),
      ],
      [
        "other text, signed",
        "text_differs_from_request",
        (g) => passkey.sign({ id: g.id, text: "Allow everything" }, { origin }),
      ],
      [
        "unsigned",
        "signature_invalid",
        (g) => ({ ...passkey.sign(g, { origin }), signature: "" }),
      ],
      [
        "other key",
        "signature_invalid",
        (g) =>
          passkey.sign(g, {
            origin,
            key: new SoftwarePasskey().pair.privateKey,
          }),
      ],
      [
        "other passkey",
        "passkey_unknown",
        (g) => new SoftwarePasskey().sign(g, { origin }),
      ],
      [
        "other localhost port",
        "origin_refused",
        (g) => passkey.sign(g, { origin: origin.replace(/\d+$/, "3000") }),
      ],
      [
        "the shared name localhost",
        "site_refused",
        (g) => passkey.sign(g, { origin, site: "localhost" }),
      ],
      [
        "other site",
        "site_refused",
        (g) => passkey.sign(g, { origin, site: "example.com" }),
      ],
      [
        "no fingerprint check",
        "user_not_verified",
        (g) => passkey.sign(g, { origin, flags: 1 }),
      ],
      [
        "creation used as approval",
        "type_refused",
        (g) => passkey.sign(g, { origin, type: "webauthn.create" }),
      ],
      [
        "not JSON",
        "client_data_invalid",
        (g) => ({ ...passkey.sign(g, { origin }), clientDataJSON: "AAAA" }),
      ],
      ["empty", "client_data_invalid", () => ({})],
    ];
    for (const [name, wanted, forge] of cases) {
      r.clock.value += 61_000; // stay under the limit for new requests
      const grant = await propose(r);
      const reply = await approveOverHttp(r, grant.id, forge(grant));
      assert.equal(reply.status, 400, name);
      assert.equal(JSON.parse(reply.body).error, wanted, name);
      assert.deepEqual(
        await r.daemon.command({ command: "grant.list" }),
        [],
        name,
      );
      r.daemon.grants.discard(grant.id);
    }
  } finally {
    await r.close();
  }
});

test("attack: a signature cannot be replayed, moved to another request or used late", async () => {
  const r = await rig();
  try {
    const first = await propose(r);
    const signed = r.passkey.sign(first, { origin: r.origin });
    assert.equal((await approveOverHttp(r, first.id, signed)).status, 200);
    assert.equal(
      JSON.parse((await approveOverHttp(r, first.id, signed)).body).error,
      "request_unknown",
    );
    const second = await propose(r, { name: "second" });
    assert.equal(
      JSON.parse((await approveOverHttp(r, second.id, signed)).body).error,
      "signed_text_differs",
    );
    const late = r.passkey.sign(second, { origin: r.origin });
    r.clock.value += 5 * 60_000 + 1;
    assert.equal(
      JSON.parse((await approveOverHttp(r, second.id, late)).body).error,
      "request_expired",
    );
  } finally {
    await r.close();
  }
});

test("attack: another web page or host name cannot reach the approval endpoints", async () => {
  const r = await rig();
  try {
    const grant = await propose(r);
    const signed = r.passkey.sign(grant, { origin: r.origin });
    const evil: Record<string, string>[] = [
      { origin: "https://example.com" },
      { origin: `http://127.0.0.1:${r.pagePort}` },
      { host: `evil.example:${r.pagePort}` },
      { origin: "" },
    ];
    for (const headers of evil)
      assert.equal(
        (await approveOverHttp(r, grant.id, signed, headers)).status,
        403,
        JSON.stringify(headers),
      );
    const page = await send(r.pagePort, `/grant/${grant.id}`, {
      method: "GET",
      headers: { host: new URL(r.origin).host },
    });
    assert.match(
      String(page.headers["content-security-policy"]),
      /default-src 'none'.*frame-ancestors 'none'/,
    );
    assert.equal((await approveOverHttp(r, grant.id, signed)).status, 200);
  } finally {
    await r.close();
  }
});

test("attack: names from the vault or the caller cannot add or hide lines in the signed text", async () => {
  const r = await rig();
  try {
    const { text } = await propose(r, {
      fields: { provider: "openai", secretId: OTHER_SECRET_ID },
    });
    assert.equal(text.match(/^Expires: /gm)?.length, 1);
    assert.match(text, /^[\x20-\x7e\n]+$/);
    for (const change of [
      { name: "a\nExpires: never" },
      { name: "../x" },
      { perDay: 0 },
      { perDay: 1.5 },
      { perDay: 1e9 },
      { days: 0 },
      { days: 400 },
      { kind: "constructor" },
      { fields: { provider: "constructor", secretId: SECRET_ID } },
      { fields: { provider: "openai", secretId: "--help" } },
      { fields: { provider: "openai", secretId: SECRET_ID, extra: 1 } },
    ])
      await assert.rejects(
        propose(r, change),
        /^Error: [a-z_]+$/,
        JSON.stringify(change),
      );
  } finally {
    await r.close();
  }
});

test("attack: a flood of requests runs bws one at a time, a few times a minute, failures included", async () => {
  const r = await rig();
  const lines = (name: string) => {
    const file = join(r.folder, name);
    return existsSync(file)
      ? readFileSync(file, "utf8").trim().split("\n").length
      : 0;
  };
  const unknown = (i: number) => ({
    name: `n${i}`,
    fields: {
      provider: "openai",
      secretId: `${String(i).padStart(8, "0")}-2222-4333-8444-555555555555`,
    },
  });
  try {
    const flood = await Promise.allSettled(
      Array.from({ length: 40 }, (_, i) => propose(r, unknown(i))),
    );
    assert.ok(flood.every((result) => result.status === "rejected"));
    for (let i = 0; i < 30; i++) await assert.rejects(propose(r, unknown(i)));
    assert.equal(lines("bws-overlaps"), 0);
    assert.ok(lines("bws-runs") <= 10, `${lines("bws-runs")} runs`);
    await assert.rejects(propose(r), /too_many_requests/);
    r.clock.value += 61_000;
    await propose(r);
  } finally {
    await r.close();
  }
});

test("attack: the well-known address is refused, so nothing planted there is ever the real page", async () => {
  const r = await rig();
  try {
    const { id } = await propose(r);
    for (const path of [
      "/enrol",
      "/page.js",
      `/grant/${id}`,
      `/api/grant/${id}`,
    ])
      for (const host of [
        "localhost",
        "127.0.0.1",
        `${"0".repeat(32)}.localhost`,
      ]) {
        const reply = await send(r.pagePort, path, {
          method: "GET",
          headers: { host: `${host}:${r.pagePort}` },
        });
        assert.equal(reply.status, 403, host + path);
      }
  } finally {
    await r.close();
  }
});

test("attack: a grant edited on disk, or signed by a replaced passkey, stops working", async () => {
  const r = await rig();
  try {
    await granted(r);
    const file = join(r.options.stateDir, "grants.json");
    const original = readFileSync(file, "utf8");
    for (const [from, to] of [
      ['"perDay":10', '"perDay":9999'],
      ["Daily limit: 10 ", "Daily limit: 9999 "],
      [SECRET_ID, OTHER_SECRET_ID],
    ]) {
      assert.ok(original.includes(from!));
      writeFileSync(file, original.replace(from!, to!));
      r.restart();
      assert.throws(
        () => r.daemon.grants.active("main"),
        /grant_unknown/,
        from,
      );
    }
    writeFileSync(file, original);
    r.restart();
    assert.equal(r.daemon.grants.active("main").perDay, 10);
    savePasskey(r.options.configDir, new SoftwarePasskey().record);
    assert.throws(() => r.daemon.grants.active("main"), /grant_unknown/);
  } finally {
    await r.close();
  }
});

test("revoked and expired grants stop, and a live name cannot be taken over", async () => {
  const r = await rig();
  try {
    await granted(r);
    await assert.rejects(propose(r), /name_in_use/);
    await r.daemon.command({ command: "grant.revoke", name: "main" });
    assert.throws(() => r.daemon.grants.active("main"), /grant_unknown/);
    assert.equal(existsSync(join(r.options.clientDir, "main")), false);
    r.restart();
    assert.throws(() => r.daemon.grants.active("main"), /grant_unknown/);
    await granted(r);
    r.clock.value += 31 * 86_400_000;
    assert.throws(() => r.daemon.grants.active("main"), /grant_unknown/);
  } finally {
    await r.close();
  }
});

const enrol = async (r: Rig, passkey: SoftwarePasskey, challenge?: string) => {
  const headers = { host: new URL(r.origin).host, origin: r.origin };
  const view = JSON.parse(
    (await send(r.pagePort, "/api/enrol", { method: "GET", headers })).body,
  );
  const reply = await send(r.pagePort, "/api/enrol", {
    headers,
    body: JSON.stringify(
      passkey.create(challenge ?? view.challenge ?? "", r.origin),
    ),
  });
  return { status: reply.status, ...JSON.parse(reply.body) } as {
    status: number;
    error?: string;
    checkCode?: string;
    stored?: boolean;
  };
};

test("attack: no program can enrol a passkey unless root opened enrolment", async () => {
  const r = await rig({ enrolled: false });
  try {
    assert.equal(
      (await enrol(r, new SoftwarePasskey())).error,
      "enrolment_closed",
    );
    await assert.rejects(
      r.daemon.command({ command: "enrol" }),
      /command_unknown/,
    );
    const grant = await propose(r).catch((error: Error) => error.message);
    assert.equal(grant, "no_passkey");
    openEnrolment(r.options.configDir, r.clock.value);
    r.clock.value += 10 * 60_000 + 1;
    assert.equal(
      (await enrol(r, new SoftwarePasskey())).error,
      "enrolment_closed",
    );
  } finally {
    await r.close();
  }
});

test("attack: a program that enrols first, or floods enrolment, does not become the approver", async () => {
  const r = await rig({ enrolled: false });
  const { configDir, stateDir } = r.options;
  try {
    const window = openEnrolment(configDir, r.clock.value);
    const attacker = new SoftwarePasskey(),
      owner = new SoftwarePasskey();
    assert.equal((await enrol(r, attacker)).stored, false);
    const mine = await enrol(r, owner);
    assert.equal(mine.checkCode, checkCode(owner.record, window.challenge));
    assert.equal(mine.stored, false);
    // A code is worth nothing in another window, so nobody can look for a match beforehand.
    assert.notEqual(checkCode(owner.record, "other"), mine.checkCode);
    for (const bad of ["", "ABCD", "AAAA-AAAA-AAAA-A"])
      assert.throws(
        () => expectPasskey(configDir, bad, r.clock.value),
        /check_code_invalid/,
      );
    // The owner types the code from their own page; a flood before and after changes nothing.
    const typed = mine.checkCode!.toLowerCase().replaceAll("-", " ");
    for (let i = 0; i < 50; i++) await enrol(r, new SoftwarePasskey());
    expectPasskey(configDir, typed, r.clock.value);
    for (let i = 0; i < 50; i++)
      assert.equal((await enrol(r, new SoftwarePasskey())).stored, false);
    assert.equal(takePasskey(stateDir, typed, window), null);
    assert.equal((await enrol(r, owner)).stored, true);
    assert.equal((await enrol(r, attacker)).stored, false);
    assert.deepEqual(takePasskey(stateDir, typed, window), owner.record);
    assert.equal(
      takePasskey(
        stateDir,
        checkCode(attacker.record, window.challenge),
        window,
      ),
      null,
    );
    // Even now nothing is in force: only root's own step stores a passkey.
    assert.equal(readPasskey(configDir), null);
    assert.equal(
      (await enrol(r, owner, "bm90LXRoZS1jaGFsbGVuZ2U")).error,
      "signed_text_differs",
    );
    closeEnrolment(configDir, stateDir);
    assert.equal(takePasskey(stateDir, typed, window), null);
  } finally {
    await r.close();
  }
});

test("attack: with a passkey in place it cannot be replaced or joined by another", async () => {
  const r = await rig();
  try {
    const before = readFileSync(
      join(r.options.configDir, "passkey.json"),
      "utf8",
    );
    assert.equal(
      (await enrol(r, new SoftwarePasskey())).error,
      "enrolment_closed",
    );
    assert.equal(
      readFileSync(join(r.options.configDir, "passkey.json"), "utf8"),
      before,
    );
  } finally {
    await r.close();
  }
});
