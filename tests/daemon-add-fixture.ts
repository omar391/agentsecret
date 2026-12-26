import assert from "node:assert/strict";
import type { TestContext } from "node:test";
import { createHash } from "node:crypto";
import {
  chmodSync,
  mkdtempSync,
  readdirSync,
  readFileSync,
  renameSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
// @ts-expect-error plain JavaScript fixture, shared with the .mjs tests
import { ACCESS_TOKEN, fakeBitwarden } from "./bitwarden-fake.mjs";
import { rig, SECRET_ID, VAULT_TOKEN, send, type Rig } from "./daemon-helpers";

export const VALUE = "sk-SYNTHETIC-new-key-must-not-escape-0123456789";
export const ARGS = [
  "--name",
  "fresh",
  "--provider",
  "openai",
  "--per-day",
  "5",
  "--days",
  "2",
];
export const INPUT = {
  ticket: "a".repeat(32),
  class: "proxy",
  name: "fresh",
  provider: "openai",
  perDay: 5,
  days: 2,
};

export function page(r: Rig, ticket = INPUT.ticket) {
  const path = "/api/add/" + ticket;
  const request = async (input?: unknown, origin = r.origin) => {
    const res = await send(r.pagePort, path, {
      headers: { host: new URL(r.origin).host, origin },
      method: input ? "POST" : "GET",
      body: JSON.stringify(input),
    });
    assert.ok(!res.body.includes(VALUE));
    return JSON.parse(res.body);
  };
  const sign = async (value = VALUE, origin = r.origin) => {
    const view = await request();
    assert.ok(view.enter);
    const challenge = createHash("sha256")
      .update(view.challenge + "\0" + value)
      .digest("base64url");
    return {
      ...r.passkey.sign({ id: ticket, text: view.text }, { origin, challenge }),
      value,
    };
  };
  return { request, sign };
}

/** A daemon behind a real control socket, with a fake Bitwarden and a `bws` that notes its argv. */
export async function world(
  t: TestContext,
  options: Record<string, unknown> = {},
) {
  const r = await rig();
  const bws = fakeBitwarden({ secretId: SECRET_ID, ...options });
  writeFileSync(join(r.options.configDir, "bws-token"), ACCESS_TOKEN);
  const real = `${r.options.bws}-real`;
  renameSync(r.options.bws, real);
  writeFileSync(
    r.options.bws,
    `#!/bin/sh\necho "$@" >> "${r.folder}/bws-argv"\nBWS_ACCESS_TOKEN="$(cat "${r.folder}/token-for-bws")" exec "${real}" "$@"\n`,
  );
  chmodSync(r.options.bws, 0o755);
  writeFileSync(join(r.folder, "token-for-bws"), VAULT_TOKEN);
  r.options.fetch = bws.fetch;
  r.options.peerUid = () => process.getuid!();
  r.restart();
  const short = mkdtempSync(join(tmpdir(), "as-")); // socket paths are limited in length
  const socket = join(short, "c.sock");
  const commands: string[] = [];
  const received = Promise.withResolvers<string>();
  const server = createServer((peer) => {
    r.daemon.control(peer);
    peer.on("data", (data) => {
      commands.push(String(data));
      if (String(data).includes("secret.add"))
        received.resolve(JSON.parse(String(data)).ticket);
    });
  });
  await new Promise<void>((resolve) => server.listen(socket, resolve));
  t.after(async () => {
    server.close();
    rmSync(short, { recursive: true, force: true });
    await r.close();
  });
  return {
    ...page(r),
    commands,
    received: received.promise,
    r,
    bws,
    socket,
    secretAdd: (change = {}) =>
      r.daemon.command({ command: "secret.add", ...INPUT, ...change }),
    clean(...other: unknown[]) {
      for (const text of [
        everyFile(r.folder),
        JSON.stringify([commands, bws.requests, process.argv, ...other]),
      ])
        assert.equal(text.includes(VALUE), false);
    },
  };
}

const everyFile = (folder: string): string =>
  readdirSync(folder)
    .map((name) => join(folder, name))
    .map((path) =>
      statSync(path).isDirectory()
        ? everyFile(path)
        : readFileSync(path, "utf8"),
    )
    .join("\n");

/** Collect what a command prints, and react to it as the owner would. */
export function printed(t: TestContext) {
  const lines: string[] = [];
  for (const method of ["log", "error"] as const)
    t.mock.method(console, method, (...parts: unknown[]) => {
      lines.push(parts.join(" "));
    });
  return () => lines.join("\n");
}
