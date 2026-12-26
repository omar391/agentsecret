/**
 * The daemon's one write to Bitwarden: store a new provider key that its owner typed.
 *
 * It only creates: the secret, and the `agentsecret` project when the account has none. It never
 * reads a value back to the caller, never changes or deletes anything, and answers with the new ID
 * or a short code. The key reaches Bitwarden encrypted over HTTPS, not
 * through `bws`, which takes a value only as an argument that every local account can see.
 */
import { readFileSync } from "node:fs";
import {
  bitwardenSession,
  chooseProject,
  createSecret,
  refusedByBitwarden,
  type BitwardenSession,
  type Project,
  type Transport,
} from "../../protocol/bitwarden";
import type { SecretClasses } from "./classes";
import type { GrantBook } from "./grants";
import type { AuditLog } from "./ledger";
import type { Provider } from "./providers";

const ADDS_PER_MINUTE = 3;
/** Less than the control socket waits, so the caller always gets an answer. */
const DEADLINE_MS = 45_000;

const codeOf = (error: unknown) =>
  (error as { code?: unknown }).code ?? (error as Error).message;

export function secretAdder(options: {
  tokenFile: string;
  server?: string;
  fetch: Transport;
  providers: Record<string, Provider>;
  grants: GrantBook;
  classes: SecretClasses;
  audit: AuditLog;
  tick: () => number;
}) {
  const { tokenFile, server, grants, audit, tick } = options;
  let busy = false;
  let added: number[] = [];

  async function store(title: string, value: string): Promise<string> {
    const signal = AbortSignal.timeout(DEADLINE_MS);
    const transport: Transport = (url, init) => {
      if (!url.startsWith("https://")) throw new Error("vault_not_https");
      return options.fetch(url, { ...init, redirect: "error", signal });
    };
    let session: BitwardenSession;
    let project: Project;
    try {
      session = await bitwardenSession(transport, {
        accessToken: readFileSync(tokenFile, "utf8").trim(),
        // As `bws` derives them from its server URL.
        ...(server && {
          apiUrl: `${server}/api`,
          identityUrl: `${server}/identity`,
        }),
      });
      project = await chooseProject(transport, session);
    } catch (error) {
      if (codeOf(error) !== "vault_provider_rejected_request")
        throw new Error(String(codeOf(error)));
      throw new Error(
        refusedByBitwarden(error)
          ? "vault_token_rejected"
          : "vault_provider_unavailable",
      );
    }
    if (!project.write) throw new Error("vault_account_read_only");
    try {
      return await createSecret(transport, session, project.id, title, value);
    } catch (error) {
      // Refused means nothing was stored. Anything else may have stored it.
      throw new Error(
        refusedByBitwarden(error)
          ? "vault_write_refused"
          : "save_outcome_unknown",
      );
    }
  }

  return async (input: Record<string, unknown>) => {
    const { provider, value } = input;
    const name = grants.check(input);
    if (
      typeof provider !== "string" ||
      !Object.hasOwn(options.providers, provider)
    )
      throw new Error("provider_unknown");
    // It becomes an HTTP header, so allow visible characters only.
    if (typeof value !== "string" || !/^[\x21-\x7e]{8,8192}$/.test(value))
      throw new Error("secret_value_unusable");
    if (busy) throw new Error("vault_busy");
    added = added.filter((at) => tick() - at < 60_000);
    if (added.length >= ADDS_PER_MINUTE) throw new Error("too_many_requests");
    added.push(tick()); // before the write, so failures count too
    busy = true;
    try {
      const secretId = await store(name, value);
      options.classes.claim(secretId, "proxy");
      audit.write({ event: "secret_added", grant: name });
      return { secretId };
    } catch (error) {
      const reason = (error as Error).message;
      audit.write({
        event: "secret_refused",
        grant: name,
        reason: /^[a-z_]{1,40}$/.test(reason) ? reason : "failed",
      });
      throw error;
    } finally {
      busy = false;
    }
  };
}
