/** A single in-memory approval. Only the page can supply a new value. */
import { createHash, randomBytes } from "node:crypto";
import type { SecretClasses } from "./classes";
import type { AuditLog } from "./ledger";
import { challengeFor, verifyAssertion, type Passkey } from "./passkey";
import { openValue, type VaultApi } from "./vault-api";
import {
  reserve,
  workerApi,
  type WorkerDeposit,
  type WorkerTransport,
} from "./worker";

const lifetime = 5 * 60_000;
type Input = Record<string, unknown>;
type View = {
  text: string;
  challenge: string;
  credentialId: string;
  enter: boolean;
};
type Pending = {
  ticket: string;
  view: () => Promise<View>;
  approve: (input: Record<string, string>) => Promise<string>;
  cancel: () => string;
};

export function workerDeposits(options: {
  config?: () => WorkerDeposit | undefined;
  transport?: WorkerTransport;
  origin: string;
  now: () => number;
  tick: () => number;
  passkey: () => Passkey | null;
  api: VaultApi;
  classes: SecretClasses;
  audit: AuditLog;
}) {
  const { now, tick, classes, api, passkey, origin, audit } = options;
  const target = structuredClone(options.config?.());
  if (target !== undefined) reserve(target, classes);
  // One configured Worker. Hold its slot from the first read until the PUT settles.
  let pending: Pending | undefined;

  function request(input: Input, signal?: AbortSignal) {
    const id = randomBytes(16).toString("hex");
    const report = (result: string) => {
      audit.tryWrite({ event: "worker_deposit", request: id, result });
      return result;
    };
    const { command, ticket, worker, binding, mode, source, ...extra } = input;
    if (mode !== "live") return report("live_only");
    if (Array.isArray(source) || Array.isArray(binding) || "secrets" in extra)
      return report("one_secret_only");
    if (!target) return report("deposit_disabled");
    const enter = source === "new";
    if (
      Object.keys(extra).length ||
      typeof ticket !== "string" ||
      !/^[a-f0-9]{32}$/.test(ticket) ||
      worker !== target.worker ||
      binding !== target.binding ||
      typeof source !== "string" ||
      (!enter && source !== target.secretId)
    )
      return report("deposit_invalid");
    if (pending) return report("worker_busy");
    const key = passkey();
    if (!key) return report("no_passkey");
    const expires = now() + lifetime;
    const deadline = tick() + lifetime;
    let resolve!: (result: string) => void;
    const receipt = new Promise<string>((done) => {
      resolve = done;
    });
    let checking = false;
    let consumed = false;
    let result: string | undefined;
    const timer = setTimeout(() => cancel("request_expired"), lifetime).unref();
    const abort = () => cancel("cancelled");
    function finish(code: string) {
      if (result) return result;
      clearTimeout(timer);
      signal?.removeEventListener("abort", abort);
      pending = undefined;
      result = report(code);
      resolve(result);
      return result;
    }
    function cancel(code: string) {
      return consumed ? "outcome_unknown" : finish(code);
    }
    function check() {
      if (result || consumed) throw new Error("request_unknown");
      if (now() >= expires || tick() >= deadline)
        throw new Error(finish("request_expired"));
      if (key !== passkey()) throw new Error(finish("passkey_changed"));
      if (JSON.stringify(target) !== JSON.stringify(options.config?.()))
        throw new Error(finish("target_changed"));
    }

    const inspect = async () => {
      check();
      classes.require(target.tokenId, "cloudflare");
      const auth = await api.readDetails(target.tokenId);
      check();
      if (
        auth.revisionDate !== target.tokenRevision ||
        !/^[A-Za-z0-9_-]{16,256}$/.test(auth.value)
      )
        throw new Error("token_changed");
      const worker = workerApi(target, auth.value, options.transport);
      let name = "New value on this page";
      let revision = "";
      let value = "";
      if (!enter) {
        classes.require(source, "deposit");
        const record = await api.readDetails(source);
        check();
        if (!/^[\x20-\x7e]{1,128}$/.test(record.name))
          throw new Error("name_invalid");
        name = JSON.stringify(record.name) + " (" + record.id + ")";
        revision = record.revisionDate;
        value = openValue(record.value);
        if (value === auth.value) throw new Error("secret_refused");
      }
      const live = await worker.inspect(check);
      check();
      return { worker, live, name, revision, value, token: auth.value };
    };

    type Snapshot = Awaited<ReturnType<typeof inspect>>;
    const textFor = ({ name, live }: Snapshot) =>
      [
        "AgentSecret Worker deposit",
        "Source: " + name,
        "Destination: " + target.binding + " (secret_text)",
        "Cloudflare account: " + target.account,
        "Worker: " + target.worker,
        "Environment: default (live)",
        "Version: " + live.version,
        "Existing bindings:",
        ...(live.bindings.length
          ? live.bindings.map((b) => "  " + b.name + " (" + b.type + ")")
          : ["  None"]),
        "Other binding details are not shown.",
        "Effect: Set this secret and deploy a new version immediately.",
        "Use: one time",
        "Expires: " + new Date(expires).toISOString(),
        "Request: " + id,
      ].join("\n");
    // The socket ticket only routes the page. Each attempt has its own daemon ID.
    const salt = randomBytes(32);
    const freeze = (s: Snapshot) => {
      const text = textFor(s);
      // Even an inconsistent read with an unchanged revision cannot substitute a value.
      // Keep the salt private so the page cannot test guesses about a stored value.
      const fingerprint = createHash("sha256")
        .update(salt)
        .update(s.token + "\0" + s.value + "\0")
        .update(s.live.canonical)
        .digest("hex");
      const challenge = challengeFor(
        id,
        [text, s.revision, target.tokenRevision, fingerprint].join("\0"),
      );
      return { text, challenge, credentialId: key.credentialId, enter };
    };

    async function recheck(view: View) {
      const fresh = await inspect();
      if (freeze(fresh).challenge !== view.challenge)
        throw new Error("source_changed");
      return fresh;
    }

    const approve = async (input: Record<string, string>) => {
      if (checking || result) return "request_unknown";
      checking = true;
      try {
        const view = await ready;
        check();
        const {
          value,
          text,
          credentialId,
          clientDataJSON,
          authenticatorData,
          signature,
          ...other
        } = input;
        if (
          !view ||
          text !== view.text ||
          Object.keys(other).length ||
          enter !== Object.hasOwn(input, "value")
        )
          return finish("deposit_invalid");
        // The browser freezes its masked entry before invoking WebAuthn.
        const entry = enter ? openValue(value) : "";
        const challenge = createHash("sha256")
          .update(view.challenge + "\0" + entry)
          .digest("base64url");
        verifyAssertion(
          { credentialId, clientDataJSON, authenticatorData, signature },
          { origin, challenge, passkey: key },
        );
        const fresh = await recheck(view);
        check();
        if (entry === fresh.token) return finish("deposit_refused");
        consumed = true;
        return finish(await fresh.worker.put(enter ? entry : fresh.value));
      } catch {
        return finish(consumed ? "outcome_unknown" : "deposit_refused");
      }
    };

    const ready = Promise.resolve()
      .then(inspect)
      .then(freeze)
      .catch(() => {
        finish("deposit_refused");
        return undefined;
      });
    pending = {
      ticket,
      approve,
      cancel: abort,
      async view() {
        const view = await ready;
        check();
        if (!view || checking) throw new Error("request_unknown");
        return view;
      },
    };
    if (signal?.aborted) abort();
    else signal?.addEventListener("abort", abort, { once: true });
    return receipt;
  }

  function once(ticket: string) {
    if (!pending || pending.ticket !== ticket)
      throw new Error("request_unknown");
    return pending;
  }
  return { request, once };
}
export type WorkerDeposits = ReturnType<typeof workerDeposits>;
