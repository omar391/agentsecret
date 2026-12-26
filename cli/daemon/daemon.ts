/** Puts the parts together. It opens no ports itself, so tests and launchd can supply them. */
import {
  createHash,
  createHmac,
  randomBytes,
  timingSafeEqual,
} from "node:crypto";
import {
  existsSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import type { RequestListener } from "node:http";
import type { Socket } from "node:net";
import { join } from "node:path";
import type { Transport } from "../../protocol/bitwarden";
import { VERSION } from "../../src/version";
import { secretAdder } from "./adder";
import { proxied, SecretClasses } from "./classes";
import { pageOrigin } from "./config";
import { pendingEntries } from "./entry";
import type { BuildVerifier } from "./deploy";
import { workerActions } from "./deposit";
import type { WorkerDeploy, WorkerDeposit, WorkerTransport } from "./worker";
import { passkeyReader } from "./enrolment";
import { GrantBook } from "./grants";
import { AuditLog, Usage } from "./ledger";
import { createPage } from "./page";
import { aiKeyKind, PROVIDERS, type Provider } from "./providers";
import { createProxy } from "./proxy";
import { VaultApi, vaultFetch } from "./vault-api";
import { BwsVault, type Vault } from "./vault";

export interface DaemonOptions {
  /** Written by root, read by the daemon. */
  configDir: string;
  /** Private to the daemon. */
  stateDir: string;
  /** Written by the daemon, readable by the owner's account. */
  clientDir: string;
  bws: string;
  bwsServer?: string;
  ownerUid: number;
  /** The random name from config.ts. */
  pageHost: string;
  pagePort: number;
  proxyPort: number;
  providers?: Record<string, Provider>;
  /** How requests reach Bitwarden. Tests replace it; otherwise Node's own fetch. */
  fetch?: Transport;
  workerDeposit?: () => WorkerDeposit | undefined;
  workerDeploy?: () => WorkerDeploy | undefined;
  verifyBuild?: BuildVerifier;
  workerTransport?: WorkerTransport;
  now?: () => number;
  /** Milliseconds on a clock that nobody can set. */
  tick?: () => number;
  /** The user behind a control connection. Unknown callers must throw or return another ID. */
  peerUid?: (socket: Socket) => number;
}

export interface Daemon {
  page: RequestListener;
  proxy: RequestListener;
  control: (socket: Socket) => void;
  command(input: Record<string, unknown>): Promise<unknown>;
  localToken(name: string): string;
  grants: GrantBook;
  usage: Usage;
  vault: Vault;
}

const MAX_COMMAND_BYTES = 64 * 1024;

export function createDaemon(options: DaemonOptions): Daemon {
  const { configDir, stateDir, clientDir, pagePort, proxyPort } = options;
  const now = options.now ?? Date.now;
  const providers = options.providers ?? PROVIDERS;
  const origin = pageOrigin(options.pageHost, pagePort);
  const passkey = passkeyReader(configDir);
  const audit = new AuditLog(join(stateDir, "audit.jsonl"), now);
  const usage = new Usage(join(stateDir, "usage.json"), now);
  const classes = new SecretClasses(stateDir);
  const access = {
    tokenFile: join(configDir, "bws-token"),
    server: options.bwsServer,
    tick: options.tick ?? (() => performance.now()),
  };
  const api = new VaultApi({ ...access, fetch: options.fetch ?? vaultFetch });
  const entries = pendingEntries({ origin, now, tick: access.tick, passkey });
  const worker = workerActions({
    deposit: options.workerDeposit,
    deploy: options.workerDeploy,
    verifyBuild: options.verifyBuild,
    ownerUid: options.ownerUid,
    transport: options.workerTransport,
    entries,
    api,
    classes,
    audit,
  });
  const vault = new BwsVault({
    ...access,
    bws: options.bws,
    home: stateDir,
    now,
  });

  // Local tokens come from one private key and the grant's ID, so there is no token list to steal.
  const keyFile = join(stateDir, "local-token-key");
  if (!existsSync(keyFile))
    writeFileSync(keyFile, randomBytes(32), { mode: 0o600, flag: "wx" });
  const tokenKey = readFileSync(keyFile);
  if (tokenKey.length !== 32) throw new Error("token_key_damaged");
  const tokenOf = (grantId: string) =>
    `aslocal-${createHmac("sha256", tokenKey).update(grantId).digest("hex")}`;

  /** Keep one token file per live grant, and no others. */
  const syncTokens = () => {
    const live = new Map(
      grants
        .list()
        .filter((grant) => proxied(grant.kind))
        .map((grant) => [grant.name, tokenOf(grant.id)]),
    );
    for (const name of readdirSync(clientDir))
      if (!live.has(name)) rmSync(join(clientDir, name), { force: true });
    for (const [name, token] of live)
      writeFileSync(join(clientDir, name), token, { mode: 0o600 });
  };
  const grants: GrantBook = new GrantBook({
    file: join(stateDir, "grants.json"),
    origin,
    kinds: { "ai-key": aiKeyKind(providers, vault, classes) },
    passkey,
    now,
    changed: () => syncTokens(),
  });
  syncTokens();

  const digest = (text: string) => createHash("sha256").update(text).digest();
  const grantFor = (token: string) => {
    const wanted = digest(token);
    const found = grants.find(
      (grant) =>
        proxied(grant.kind) &&
        timingSafeEqual(digest(tokenOf(grant.id)), wanted),
    );
    if (!found) throw new Error("token_refused");
    classes.require(found.fields.secretId as string, "proxy");
    return found;
  };

  const addSecret = secretAdder({
    entries,
    api,
    tick: access.tick,
    providers,
    classes,
    grants,
    audit,
  });

  const commands: Record<string, (input: Record<string, unknown>) => unknown> =
    {
      status: () => ({
        version: VERSION,
        pid: process.pid,
        passkey: Boolean(passkey()),
        grants: grants.list().length,
        proxy: `http://127.0.0.1:${proxyPort}`,
        page: origin,
      }),
      "grant.propose": async (input) => {
        const { id, name, text } = await grants.propose(input);
        audit.write({ event: "grant_requested", grant: name });
        return { id, text, url: `${origin}/grant/${id}` };
      },
      "grant.state": ({ id }) => ({
        state: grants.list().some((grant) => grant.id === id)
          ? "approved"
          : grants.proposal(String(id)) && "waiting",
      }),
      "grant.list": () =>
        grants.list().map((grant) => ({
          name: grant.name,
          kind: grant.kind,
          text: grant.text,
          perDay: grant.perDay,
          usedToday: usage.today(grant.id),
          expiresAt: grant.expiresAt,
          ...(proxied(grant.kind) && {
            tokenFile: join(clientDir, grant.name),
          }),
        })),
      "grant.revoke": ({ name }) => {
        grants.revoke(name);
        vault.forget();
        audit.write({ event: "grant_revoked", grant: String(name) });
        return { revoked: name };
      },
      audit: () => audit.recent(),
    };
  const command = async (
    input: Record<string, unknown>,
    signal?: AbortSignal,
  ) => {
    if (
      input?.command === "worker.deposit" ||
      input?.command === "worker.deploy"
    )
      return worker(input, signal);
    if (input?.command === "secret.add") return addSecret(input, signal);
    if (
      typeof input?.command !== "string" ||
      !Object.hasOwn(commands, input.command)
    )
      throw new Error("command_unknown");
    return commands[input.command]!(input);
  };

  /** One JSON line in, one JSON line out. The kernel tells us who is calling. */
  const control = (socket: Socket) => {
    socket.on("error", () => {});
    let caller = -1;
    try {
      caller = options.peerUid?.(socket) ?? -1;
    } catch {
      /* stays unknown */
    }
    if (caller !== options.ownerUid && caller !== 0) {
      audit.write({ event: "caller_refused" });
      socket.end(`${JSON.stringify({ error: "caller_refused" })}\n`);
      return;
    }
    const patience = setTimeout(() => socket.destroy(), 5000);
    socket.on("close", () => clearTimeout(patience));
    let text = "";
    let answered = false;
    socket.setEncoding("utf8").on("data", async (chunk: string) => {
      if (answered) return;
      text += chunk;
      if (Buffer.byteLength(text) > MAX_COMMAND_BYTES)
        return void socket.destroy();
      if (!text.includes("\n")) return;
      answered = true;
      clearTimeout(patience);
      socket.setTimeout(60_000, () => socket.destroy());
      let reply: unknown;
      try {
        const line = text.slice(0, text.indexOf("\n"));
        const input = JSON.parse(line);
        const controller = new AbortController();
        if (
          input?.command === "worker.deploy" ||
          input?.command === "worker.deposit" ||
          input?.command === "secret.add"
        ) {
          if (JSON.stringify(input) !== line)
            throw new Error(
              input.command === "secret.add"
                ? "add_invalid"
                : input.command === "worker.deploy"
                  ? "deploy_invalid"
                  : "deposit_invalid",
            );
          socket.setTimeout(
            input.command === "worker.deploy"
              ? 400_000
              : input.command === "secret.add"
                ? 380_000
                : 330_000,
          );
          socket.once("close", () => controller.abort());
        }
        reply = { ok: await command(input, controller.signal) };
      } catch (error) {
        const message = error instanceof Error ? error.message : "";
        reply = {
          error: /^[a-z_]{1,40}$/.test(message) ? message : "request_invalid",
        };
      }
      socket.end(`${JSON.stringify(reply)}\n`);
    });
  };

  audit.write({ event: "started" });
  return {
    page: createPage({
      entries,
      origin,
      configDir,
      stateDir,
      grants,
      audit,
      passkey,
      now,
    }),
    proxy: createProxy({
      port: proxyPort,
      providers,
      vault,
      usage,
      audit,
      grantFor,
    }),
    control,
    command,
    grants,
    usage,
    vault,
    localToken: (name) => {
      const grant = grants.active(name);
      if (!proxied(grant.kind)) throw new Error("token_refused");
      return tokenOf(grant.id);
    },
  };
}
