import assert from "node:assert/strict";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import {
  openEnrolment,
  pickCandidate,
  readPasskey,
  savePasskey,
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
    headers: { host: `localhost:${r.pagePort}`, origin: r.origin, ...headers },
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
        (g) => passkey.sign(g, { origin: "http://localhost:3000" }),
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
      headers: { host: `localhost:${r.pagePort}` },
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
  const headers = { host: `localhost:${r.pagePort}`, origin: r.origin };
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
  try {
    openEnrolment(r.options.configDir, r.clock.value);
    const attacker = new SoftwarePasskey(),
      owner = new SoftwarePasskey();
    assert.equal((await enrol(r, attacker)).status, 200);
    const mine = await enrol(r, owner);
    assert.equal(mine.status, 200);
    // Nothing is active until root matches the code that the owner's own page shows.
    assert.equal(readPasskey(r.options.configDir), null);
    assert.equal(mine.checkCode, checkCode(owner.record));
    assert.notEqual(checkCode(attacker.record), mine.checkCode);
    assert.deepEqual(
      pickCandidate(
        r.options.stateDir,
        mine.checkCode!.toLowerCase().replaceAll("-", " "),
      ),
      owner.record,
    );
    assert.throws(
      () => pickCandidate(r.options.stateDir, "AAAA-AAAA-AAAA"),
      /check_code_unknown/,
    );
    assert.throws(
      () => pickCandidate(r.options.stateDir, ""),
      /check_code_unknown/,
    );
    assert.equal(
      (await enrol(r, owner, "bm90LXRoZS1jaGFsbGVuZ2U")).error,
      "signed_text_differs",
    );
    let refused = 0;
    for (let i = 0; i < 30; i++)
      if ((await enrol(r, new SoftwarePasskey())).error === "enrolment_full")
        refused++;
    assert.ok(refused >= 10);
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
