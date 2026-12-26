/** Create one proxy key. The usual grant needs a separate signature over the new ID. */
import {
  createNewProject,
  createSecret,
  findProject,
  PROJECT_NAME,
  refusedByBitwarden,
} from "../../protocol/bitwarden";
import type { SecretClasses } from "./classes";
import { EntryError, type PendingEntries } from "./entry";
import type { GrantBook } from "./grants";
import type { AuditLog } from "./ledger";
import { challengeFor } from "./passkey";
import type { Provider } from "./providers";
import type { VaultApi } from "./vault-api";

const ADDS_PER_MINUTE = 3;

function vaultError(error: unknown) {
  if (error instanceof EntryError) return error;
  const code = (error as { code?: string })?.code;
  if (code === "vault_provider_rejected_request" && refusedByBitwarden(error))
    return new EntryError("vault_token_rejected");
  switch (code) {
    case "bitwarden_project_create_rejected":
    case "invalid_bitwarden_configuration":
    case "invalid_bitwarden_seed":
    case "invalid_bitwarden_response":
    case "invalid_bitwarden_encrypted_payload":
    case "bitwarden_decryption_failed":
    case "invalid_vault_response":
      return new EntryError(code);
    default:
      return new EntryError("vault_provider_unavailable");
  }
}

export function secretAdder(options: {
  api: VaultApi;
  entries: PendingEntries;
  providers: Record<string, Provider>;
  grants: GrantBook;
  classes: SecretClasses;
  audit: AuditLog;
  tick: () => number;
}) {
  const { api, grants, audit, tick, entries } = options;
  let added: number[] = [];

  async function inspect() {
    try {
      const transport = api.transport();
      const session = await api.session(transport);
      const project = await findProject(transport, session);
      if (project && !project.write)
        throw new EntryError("vault_account_read_only");
      const destination = [
        "Bitwarden Secrets Manager: " + session.apiUrl,
        "Organization: " + session.organization,
        "Project: " + (project?.id ?? 'create "' + PROJECT_NAME + '"'),
      ].join("\n");
      return { transport, session, project, destination };
    } catch (error) {
      throw vaultError(error);
    }
  }

  return (input: Record<string, unknown>, signal?: AbortSignal) => {
    const {
      command,
      ticket,
      provider,
      name,
      perDay,
      days,
      class: kind,
      ...extra
    } = input;
    if (
      Object.keys(extra).length ||
      kind !== "proxy" ||
      typeof ticket !== "string" ||
      !/^[a-f0-9]{32}$/.test(ticket)
    )
      throw new Error("add_invalid");
    const limits = { name, perDay, days };
    const title = grants.check(limits);
    if (
      typeof provider !== "string" ||
      !Object.hasOwn(options.providers, provider)
    )
      throw new Error("provider_unknown");

    function stillAvailable() {
      try {
        grants.check(limits);
      } catch (error) {
        if (
          error instanceof Error &&
          ["name_in_use", "too_many_requests_waiting"].includes(error.message)
        )
          throw new EntryError(error.message);
        throw error;
      }
    }

    return entries.request({
      route: "add",
      ticket,
      signal,
      report(result) {
        if (result !== "stored")
          audit.tryWrite({
            event: "secret_refused",
            grant: title,
            reason: result,
          });
      },
      validate(value) {
        // This key becomes a header. Sign and store exactly the same bytes.
        if (typeof value !== "string" || !/^[\x21-\x7e]{8,8192}$/.test(value))
          throw new EntryError("secret_value_unusable");
        return value;
      },
      async prepare({ id, expires, check }) {
        added = added.filter((at) => tick() - at < 60_000);
        if (added.length >= ADDS_PER_MINUTE)
          throw new EntryError("too_many_requests");
        added.push(tick());
        const { destination } = await inspect();
        const text = [
          "AgentSecret: create one new API key record",
          "Name: " + title,
          "Class: " + kind,
          "Provider: " + provider,
          destination,
          `Access requires separate approval (${perDay} calls/day for ${days} days).`,
          "Use: one time",
          "Expires: " + new Date(expires).toISOString(),
          "Request: " + id,
        ].join("\n");
        return {
          text,
          challenge: challengeFor(id, text),
          enter: true,
          async store(value, consume) {
            const fresh = await inspect();
            if (fresh.destination !== destination)
              throw new EntryError("target_changed");
            const { transport, session } = fresh;
            check();
            stillAvailable();
            const project =
              fresh.project ??
              (await createNewProject(transport, session).catch((error) => {
                throw vaultError(error);
              }));
            if (!project.write) throw new EntryError("vault_account_read_only");
            if (!fresh.project) {
              check();
              stillAvailable();
            }
            // Encryption can yield. Consume only at the actual secret POST.
            const writeOnce: typeof transport = (url, init) => {
              if (init.method === "POST") consume();
              return transport(url, init);
            };
            let secretId: string;
            try {
              secretId = await createSecret(
                writeOnce,
                session,
                project.id,
                title,
                value,
                (id) => options.classes.claim(id, "proxy"),
              );
            } catch (error) {
              return {
                result: refusedByBitwarden(error)
                  ? "vault_write_refused"
                  : "save_outcome_unknown",
              };
            }
            audit.tryWrite({ event: "secret_added", grant: title });
            try {
              const grant = await grants.propose({
                ...limits,
                kind: "ai-key",
                fields: { provider, secretId },
              });
              audit.tryWrite({ event: "grant_requested", grant: title });
              return { result: "stored", grantId: grant.id };
            } catch {
              // Failure to prepare a grant cannot undo a confirmed save.
              return { result: "stored" };
            }
          },
        };
      },
    });
  };
}
