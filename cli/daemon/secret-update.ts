/** Replace only the value, under a standing grant for one revision and its successors. */
import { createHmac } from "node:crypto";
import { lstatSync } from "node:fs";
import {
  inHistory,
  readSecretDetails,
  updateSecret,
  type SecretDetails,
} from "../../protocol/bitwarden";
import type { SecretClasses } from "./classes";
import { readJson, writeJson } from "./enrolment";
import type { Grant, GrantBook, GrantKind } from "./grants";
import type { AuditLog, Usage } from "./ledger";
import type { Passkey } from "./passkey";
import { openValue, type VaultApi } from "./vault-api";

interface UpdateFields {
  secretId: string;
  secretName: string;
  revision: string;
  oldKept: boolean;
}

function checkProject(secret: SecretDetails) {
  if (secret.projectIds.length !== 1) throw new Error("vault_reply_invalid");
}

export function updateKind(
  api: VaultApi,
  classes: SecretClasses,
): GrantKind<UpdateFields> {
  return {
    most: { perDay: 10, days: 90 },
    async prepare({ secretId, ...extra }) {
      if (Object.keys(extra).length) throw new Error("fields_invalid");
      const id = classes.check(secretId, "open");
      return api.readDetails(id, async (secret, session, transport) => {
        checkProject(secret);
        openValue(secret.value);
        return {
          secretId: id,
          secretName: JSON.stringify(secret.name).replace(
            /[^\x20-\x7e]/g,
            (char) => "\\u" + char.charCodeAt(0).toString(16).padStart(4, "0"),
          ),
          revision: secret.revisionDate,
          oldKept: await inHistory(transport, session, secret),
        };
      });
    },
    approving: ({ secretId }) => classes.claim(secretId, "open"),
    lines: (fields) => [
      "Allow: replace the value of one stored secret. This grant never shows the value.",
      `Secret: ${fields.secretName} (${fields.secretId})`,
      "Any program running as you can store a value of its own choice, without asking again.",
      "Stops if anyone else changes the secret.",
      fields.oldKept
        ? "Old value: in Bitwarden's history now. 10 later changes can remove it"
        : "Old value: may be lost for good",
    ],
  };
}

interface UpdateState {
  revision: string;
  pending?: string;
  // Repeat the original receipt when the caller retries a completed write.
  previousKept: boolean;
}

function loadUpdates(file: string): Record<string, UpdateState> {
  if (!lstatSync(file, { throwIfNoEntry: false })) return {};
  const saved = readJson(file, 16 * 1024 * 1024);
  if (
    !saved ||
    typeof saved !== "object" ||
    Array.isArray(saved) ||
    Object.entries(saved).some(
      ([id, state]) =>
        !/^[0-9a-f]{32}$/.test(id) ||
        typeof state?.revision !== "string" ||
        typeof state.previousKept !== "boolean" ||
        (state.pending !== undefined &&
          (typeof state.pending !== "string" ||
            !/^[0-9a-f]{64}$/.test(state.pending))),
    )
  )
    throw new Error("updates_file_damaged");
  return saved as Record<string, UpdateState>;
}

export function secretUpdater(options: {
  api: VaultApi;
  grants: GrantBook;
  classes: SecretClasses;
  passkey: () => Passkey | null;
  usage: Usage;
  audit: AuditLog;
  file: string;
  tokenKey: Buffer;
}) {
  const { api, grants, classes, usage, audit, file } = options;
  let updates = loadUpdates(file);
  function prune() {
    // With no readable passkey no grant looks live; keep the state for later.
    if (!options.passkey()) return;
    const live = new Set(
      grants
        .list()
        .filter((g) => g.kind === "update")
        .map((g) => g.id),
    );
    const dead = Object.keys(updates).filter((id) => !live.has(id));
    if (!dead.length) return;
    for (const id of dead) delete updates[id];
    try {
      writeJson(file, updates);
    } catch {
      // Stale entries are harmless; the grant change must still finish.
    }
  }
  prune();
  let busy = false;
  const key = createHmac("sha256", options.tokenKey)
    .update("agentsecret-update-v1")
    .digest();
  const receipt = (previousKept: boolean) => ({ updated: true, previousKept });

  async function replace(grant: Grant, input: Record<string, unknown>) {
    const { command: _, name: ignored, value: raw, ...other } = input;
    if (Object.keys(other).length) throw new Error("fields_invalid");
    const { id, name } = grant;
    const fields = grant.fields as unknown as UpdateFields;
    classes.require(fields.secretId, "open");
    const value = openValue(raw);
    usage.reserve(id, grant.perDay);
    const checkLive = () => {
      if (grants.active(name).id !== id) throw new Error("grant_unknown");
    };
    const digest = (text: string) =>
      createHmac("sha256", key).update(id).update(text).digest("hex");
    const save = (state: UpdateState) => {
      const next = { ...updates, [id]: state };
      try {
        writeJson(file, next);
      } catch {
        throw new Error("save_outcome_unknown");
      }
      updates = next;
      return state;
    };
    return api.readDetails(
      fields.secretId,
      async (secret, session, transport) => {
        if (!secret.write) throw new Error("vault_account_read_only");
        checkProject(secret);
        openValue(secret.value);
        checkLive();
        let state = updates[id] ?? {
          revision: fields.revision,
          previousKept: fields.oldKept,
        };
        if (state.pending && digest(secret.value) === state.pending)
          state = save({
            revision: secret.revisionDate,
            previousKept: state.previousKept,
          });
        if (secret.revisionDate !== state.revision)
          throw new Error("secret_changed_elsewhere");
        if (secret.value === value) return receipt(state.previousKept);

        const previousKept = await inHistory(transport, session, secret);
        let sent = false;
        let refused = false;
        try {
          await updateSecret(transport, session, secret, value, () => {
            checkLive();
            api.reserveRead();
            save({
              revision: state.revision,
              pending: digest(value),
              previousKept,
            });
            sent = true;
          });
        } catch (error) {
          if (!sent) throw error;
          const status =
            (error as { providerStatus?: number }).providerStatus ?? 0;
          refused = status >= 400 && status < 500;
        }
        // A timeout may have aborted the original signal, even after a successful write.
        const after = await readSecretDetails(
          api.transport(15_000),
          session,
          secret.id,
        ).catch(() => null);
        if (after?.value === value) {
          save({ revision: after.revisionDate, previousKept });
          return receipt(previousKept);
        }
        if (refused && after?.revisionDate === state.revision) {
          save({ revision: state.revision, previousKept: state.previousKept });
          throw new Error("vault_write_refused");
        }
        throw new Error("save_outcome_unknown");
      },
    );
  }

  async function update(input: Record<string, unknown>) {
    let grant: string | undefined;
    try {
      if (busy) throw new Error("vault_busy");
      busy = true;
      try {
        const live = grants.find(
          (g) => g.name === input.name && g.kind === "update",
        );
        if (!live) throw new Error("grant_unknown");
        grant = live.name;
        const result = await replace(live, input);
        audit.tryWrite({ event: "secret_updated", grant });
        return result;
      } finally {
        busy = false;
      }
    } catch (error) {
      const message = (error as Error).message;
      const reason = /^[a-z_]{1,40}$/.test(message)
        ? message
        : "vault_unavailable";
      audit.tryWrite({ event: "update_refused", grant, reason });
      throw new Error(reason);
    }
  }
  return { update, prune };
}
