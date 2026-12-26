/** Shared fixtures for the Mac daemon tests. Every secret here is synthetic. */
import assert from "node:assert/strict";
import {
  createHash,
  generateKeyPairSync,
  sign,
  type KeyObject,
} from "node:crypto";
import {
  chmodSync,
  mkdirSync,
  mkdtempSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import {
  createServer,
  request,
  type IncomingHttpHeaders,
  type RequestListener,
  type Server,
} from "node:http";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { runInNewContext } from "node:vm";
import {
  createDaemon,
  type Daemon,
  type DaemonOptions,
} from "../cli/daemon/daemon";
import { newPageHost } from "../cli/daemon/config";
import { savePasskey } from "../cli/daemon/enrolment";
import { challengeFor, type AssertionInput } from "../cli/daemon/passkey";
import type { Provider } from "../cli/daemon/providers";

export const KEY = "sk-SYNTHETIC-provider-key-0123456789abcdef";
export const VAULT_TOKEN = "0.SYNTHETIC-vault-token:AAAAAAAAAAAAAAAAAAAAAA==";
export const SECRET_ID = "11111111-2222-4333-8444-555555555555";
export const OTHER_SECRET_ID = "99999999-2222-4333-8444-555555555555";
const b64 = (data: Buffer | string) => Buffer.from(data).toString("base64url");
const sha256 = (data: Buffer | string) =>
  createHash("sha256").update(data).digest();

/** A key held in software. It signs what a Touch ID passkey would sign. */
export class SoftwarePasskey {
  readonly pair = generateKeyPairSync("ec", { namedCurve: "P-256" });
  readonly credentialId = b64(
    sha256(
      this.pair.publicKey.export({ format: "der", type: "spki" }),
    ).subarray(0, 16),
  );
  get record() {
    return {
      credentialId: this.credentialId,
      publicKey: b64(
        this.pair.publicKey.export({ format: "der", type: "spki" }),
      ),
    };
  }
  create(challenge: string, origin: string) {
    return {
      ...this.record,
      clientDataJSON: b64(
        JSON.stringify({
          type: "webauthn.create",
          challenge,
          origin,
          crossOrigin: false,
        }),
      ),
    };
  }
  sign(
    grant: { id: string; text: string },
    {
      origin,
      site = new URL(origin).hostname,
      flags = 5,
      key = this.pair.privateKey,
      type = "webauthn.get",
      challenge = challengeFor(grant.id, grant.text),
    }: {
      origin: string;
      site?: string;
      flags?: number;
      key?: KeyObject;
      type?: string;
      challenge?: string;
    },
  ): AssertionInput & { text: string } {
    const client = Buffer.from(
      JSON.stringify({ type, challenge, origin, crossOrigin: false }),
    );
    const authenticator = Buffer.concat([
      sha256(site),
      Buffer.from([flags, 0, 0, 0, 0]),
    ]);
    return {
      text: grant.text,
      credentialId: this.credentialId,
      authenticatorData: b64(authenticator),
      clientDataJSON: b64(client),
      signature: b64(
        sign("sha256", Buffer.concat([authenticator, sha256(client)]), key),
      ),
    };
  }
}

export interface Reply {
  status: number;
  headers: IncomingHttpHeaders;
  body: string;
}
export function send(
  port: number,
  path: string,
  {
    method = "POST",
    headers = {},
    body = "{}",
    onChunk,
  }: {
    method?: string;
    headers?: Record<string, string>;
    body?: string;
    onChunk?: (text: string) => void;
  } = {},
): Promise<Reply> {
  return new Promise((resolve, reject) => {
    const outgoing = request(
      {
        host: "127.0.0.1",
        port,
        path,
        method,
        headers: { "content-type": "application/json", ...headers },
      },
      (reply) => {
        let text = "";
        reply.on("data", (chunk) => {
          text += chunk;
          onChunk?.(String(chunk));
        });
        reply.on("end", () =>
          resolve({
            status: reply.statusCode!,
            headers: reply.headers,
            body: text,
          }),
        );
        reply.on("error", reject);
      },
    );
    outgoing.on("error", reject);
    outgoing.end(method === "POST" ? body : undefined);
  });
}

export async function listen(
  handler: RequestListener,
  port = 0,
): Promise<{ server: Server; port: number }> {
  const server = createServer(handler);
  await new Promise<void>((resolve) =>
    server.listen(port, "127.0.0.1", resolve),
  );
  return { server, port: (server.address() as AddressInfo).port };
}

/** Stands in for bws: knows two secrets, counts its runs, and complains with the token on stderr. */
export function fakeBws(folder: string, token = VAULT_TOKEN): string {
  const file = join(folder, "bws");
  writeFileSync(
    file,
    `#!/bin/sh
echo run >> "${folder}/bws-runs"
mkdir "${folder}/bws-busy" 2>/dev/null || echo overlap >> "${folder}/bws-overlaps"
echo "$TMPDIR" > "${folder}/bws-tmpdir"
trap 'rmdir "${folder}/bws-busy" 2>/dev/null' EXIT
[ -e "${folder}/bws-slow" ] && sleep 0.3
if [ "$BWS_ACCESS_TOKEN" != "${token}" ]; then echo "bad token $BWS_ACCESS_TOKEN" >&2; exit 1; fi
[ -e "${folder}/bws-broken" ] && { echo "server said no to $BWS_ACCESS_TOKEN" >&2; exit 1; }
case "$1 $2 $3" in
  "secret get ${SECRET_ID}") printf '{"id":"${SECRET_ID}","key":"OPENAI_KEY","value":"${KEY}","projectId":"p"}' ;;
  "secret get ${OTHER_SECRET_ID}") printf '{"id":"${OTHER_SECRET_ID}","key":"Evil\\\\nExpires: never \\\\u202e","value":"other-value","projectId":"p"}' ;;
  *) echo "not found" >&2; exit 1 ;;
esac
`,
  );
  chmodSync(file, 0o755);
  return file;
}

export interface Rig {
  folder: string;
  daemon: Daemon;
  options: DaemonOptions;
  pagePort: number;
  proxyPort: number;
  origin: string;
  passkey: SoftwarePasskey;
  seen: { headers: IncomingHttpHeaders; url: string; body: string }[];
  /** `value` is the wall clock. `tick` is the clock nobody can set; it follows unless given. */
  clock: { value: number; tick?: number };
  restart(): void;
  stopProvider(): void;
  close(): Promise<void>;
}

/** A whole daemon in this process, with a fake vault and a fake AI provider. */
export async function rig({
  provider,
  enrolled = true,
}: { provider?: RequestListener; enrolled?: boolean } = {}): Promise<Rig> {
  const folder = mkdtempSync(join(tmpdir(), "asd-"));
  for (const name of ["config", "state", "client"])
    mkdirSync(join(folder, name), { mode: 0o700 });
  writeFileSync(join(folder, "config/bws-token"), VAULT_TOKEN, { mode: 0o600 });
  const seen: Rig["seen"] = [];
  const upstream = await listen(async (incoming, response) => {
    let body = "";
    for await (const chunk of incoming) body += chunk;
    seen.push({ headers: incoming.headers, url: incoming.url!, body });
    if (provider) return provider(incoming, response);
    response.writeHead(200, {
      "content-type": "application/json",
      "x-internal": "hidden",
    });
    response.end('{"text":"fake reply"}');
  });
  const handlers: { page?: RequestListener; proxy?: RequestListener } = {};
  const page = await listen((q, s) => handlers.page!(q, s));
  const proxy = await listen((q, s) => handlers.proxy!(q, s));
  const clock: Rig["clock"] = { value: Date.now() };
  const fake: Provider = {
    origin: `http://127.0.0.1:${upstream.port}`,
    header: "authorization",
    scheme: "Bearer ",
    paths: ["/v1/chat/completions"],
  };
  const pageHost = newPageHost();
  const options: DaemonOptions = {
    pageHost,
    configDir: join(folder, "config"),
    stateDir: join(folder, "state"),
    clientDir: join(folder, "client"),
    bws: fakeBws(folder),
    ownerUid: process.getuid!(),
    pagePort: page.port,
    proxyPort: proxy.port,
    providers: { openai: fake },
    now: () => clock.value,
    tick: () => clock.tick ?? clock.value,
  };
  const passkey = new SoftwarePasskey();
  if (enrolled) savePasskey(options.configDir, passkey.record);
  const result: Rig = {
    folder,
    options,
    pagePort: page.port,
    proxyPort: proxy.port,
    origin: `http://${pageHost}:${page.port}`,
    passkey,
    seen,
    clock,
    daemon: undefined as unknown as Daemon,
    restart() {
      result.daemon = createDaemon(options);
      handlers.page = result.daemon.page;
      handlers.proxy = result.daemon.proxy;
    },
    stopProvider() {
      upstream.server.closeAllConnections();
      upstream.server.close();
    },
    async close() {
      for (const { server } of [upstream, page, proxy]) {
        server.closeAllConnections();
        server.close();
      }
      rmSync(folder, { recursive: true, force: true });
    },
  };
  result.restart();
  return result;
}

export const REQUEST = {
  name: "main",
  kind: "ai-key",
  fields: { provider: "openai", secretId: SECRET_ID },
  perDay: 10,
  days: 30,
};

/** Ask for a grant and approve it with the software passkey; returns the local token. */
export async function granted(
  r: Rig,
  change: Record<string, unknown> = {},
): Promise<string> {
  const proposal = (await r.daemon.command({
    command: "grant.propose",
    ...REQUEST,
    ...change,
  })) as { id: string; text: string };
  r.daemon.grants.approve(
    proposal.id,
    r.passkey.sign(proposal, { origin: r.origin }),
  );
  return r.daemon.localToken((change.name as string) ?? "main");
}

/** Execute the actual page script with a software passkey and a manual expiry clock. */
export async function entryPage(r: Rig, pathname: string) {
  const nodes: Record<string, any> = { value: { value: "" } };
  const headers = { host: new URL(r.origin).host, origin: r.origin };
  const script = await send(r.pagePort, "/page.js", { method: "GET", headers });
  let next = "";
  let reply: any;
  let expire!: () => void;
  await runInNewContext(script.body, {
    location: {
      pathname,
      hostname: new URL(r.origin).hostname,
      replace: (path: string) => {
        next = path;
      },
    },
    document: { getElementById: (id: string) => (nodes[id] ??= {}) },
    setTimeout: (fn: () => void) => {
      expire = fn;
    },
    fetch: async (path: string, init?: RequestInit) => {
      assert.equal(path, "/api" + pathname);
      const res = await send(r.pagePort, path, {
        headers,
        method: init?.method ?? "GET",
        body: init?.body as string,
      });
      reply = JSON.parse(res.body);
      return { json: () => reply };
    },
    navigator: {
      credentials: {
        get: async ({ publicKey }: any) => {
          const shown = nodes.text.textContent;
          assert.equal(nodes.value.value, "");
          const proof = r.passkey.sign(
            { id: "", text: shown },
            {
              origin: r.origin,
              challenge: Buffer.from(publicKey.challenge).toString("base64url"),
            },
          );
          const bytes = (s: string) => Buffer.from(s, "base64url");
          return {
            id: proof.credentialId,
            response: {
              authenticatorData: bytes(proof.authenticatorData),
              clientDataJSON: bytes(proof.clientDataJSON),
              signature: bytes(proof.signature),
            },
          };
        },
      },
    },
    atob,
    btoa,
    crypto,
    TextEncoder,
  });

  assert.equal(nodes.entry.hidden, pathname.startsWith("/deploy/"));
  return { nodes, expire, next: () => next, reply: () => reply };
}
