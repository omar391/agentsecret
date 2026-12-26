/** A single in-memory approval. Only the page can supply a new value. */
import { createHash, randomBytes } from "node:crypto";
import type { SecretClasses } from "./classes";
import type { AuditLog } from "./ledger";
import { challengeFor } from "./passkey";
import { EntryError, type PendingEntries } from "./entry";
import { openValue, type VaultApi } from "./vault-api";
import {
  reserve,
  workerApi,
  type WorkerDeposit,
  type WorkerTransport,
} from "./worker";

export function workerDeposits(options: {
  config?: () => WorkerDeposit | undefined;
  transport?: WorkerTransport;
  entries: PendingEntries;
  api: VaultApi;
  classes: SecretClasses;
  audit: AuditLog;
}) {
  const { classes, api, entries, audit } = options;
  const target = structuredClone(options.config?.());
  if (target !== undefined) reserve(target, classes);

  return function request(
    input: Record<string, unknown>,
    signal?: AbortSignal,
  ) {
    const report = (result: string, id = randomBytes(16).toString("hex")) => {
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
    return entries.request({
      route: "deposit",
      ticket,
      signal,
      report,
      validate: openValue,
      async prepare({ id, expires, check: active }) {
        function check() {
          active();
          if (JSON.stringify(target) !== JSON.stringify(options.config?.()))
            throw new EntryError("target_changed");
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
          return { text, challenge, enter };
        };

        const view = freeze(await inspect());
        return {
          ...view,
          async store(entry, consume) {
            const fresh = await inspect();
            if (freeze(fresh).challenge !== view.challenge)
              throw new Error("source_changed");
            check();
            if (entry === fresh.token) throw new Error("deposit_refused");
            consume();
            return {
              result: await fresh.worker.put(enter ? entry : fresh.value),
            };
          },
        };
      },
    });
  };
}
