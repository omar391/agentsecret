import type { CiRule, Rule, SavedKey, VaultConnection } from "../../app/types";

/** A stored key and every rule that points at it. */
export interface KeyRow {
  id: string;
  name: string;
  vault: string;
  connectionId?: string;
  reference?: string;
  savedAt?: number;
  rules: Rule[];
}

export type RuleState = "on" | "paused";
export type KeyState = RuleState | "none";

export const keyId = (connectionId?: string, reference?: string) =>
  JSON.stringify([connectionId ?? "", reference ?? ""]);

/** A key the vault holds that was never saved through here has only its ID to go by. */
const unnamed = (reference?: string) =>
  reference ? `Vault key …${reference.slice(-4)}` : "Default vault key";

/**
 * The list is the keys written through this account plus any key a rule points at, so a key
 * added directly in the vault still shows once something may use it.
 */
export function buildKeyRows(
  saved: SavedKey[],
  rules: Rule[],
  connections: VaultConnection[],
): KeyRow[] {
  const vaultName = (connectionId?: string) =>
    connections.find((item) => item.id === connectionId)?.alias ??
    (connectionId ? "Disconnected vault" : "Default vault");
  const rows = new Map<string, KeyRow>();
  for (const key of saved)
    rows.set(keyId(key.connectionId, key.reference), {
      id: keyId(key.connectionId, key.reference),
      name: key.name ?? unnamed(key.reference),
      vault: vaultName(key.connectionId),
      connectionId: key.connectionId,
      reference: key.reference,
      savedAt: key.savedAt,
      rules: [],
    });
  for (const rule of rules) {
    const id = keyId(rule.connectionId, rule.secretId);
    let row = rows.get(id);
    if (!row) {
      row = {
        id,
        name: unnamed(rule.secretId),
        vault: vaultName(rule.connectionId),
        connectionId: rule.connectionId,
        reference: rule.secretId,
        rules: [],
      };
      rows.set(id, row);
    }
    row.rules.push(rule);
  }
  return [...rows.values()].sort((a, b) => a.name.localeCompare(b.name));
}

/** The broker refuses a rule once its vault connection is replaced or removed. */
export function ruleState(
  rule: Rule,
  connections: VaultConnection[],
  connectionsLoaded: boolean,
): RuleState {
  if (!rule.connectionId || !connectionsLoaded) return "on";
  const connection = connections.find((item) => item.id === rule.connectionId);
  if (!connection) return "paused";
  return rule.connectionRevision === undefined ||
    rule.connectionRevision === connection.revision
    ? "on"
    : "paused";
}

export function keyState(
  row: KeyRow,
  connections: VaultConnection[],
  connectionsLoaded: boolean,
): KeyState {
  if (!row.rules.length) return "none";
  return row.rules.some(
    (rule) => ruleState(rule, connections, connectionsLoaded) === "on",
  )
    ? "on"
    : "paused";
}

/** The CI jobs that can actually use a rule: release needs the rule's own opt-in too. */
export function ciFor(rule: Rule, ci: CiRule[]): CiRule[] {
  return ci.filter(
    (item) =>
      item.alias === rule.alias &&
      (item.proxy || (item.release && Boolean(rule.raw.release))),
  );
}

export function ciLabel(item: CiRule): string {
  const [repository, file] = item.workflow.split("/.github/workflows/");
  const branch = item.ref.replace(/^refs\/(heads|tags)\//, "");
  return [repository, file, branch && `${branch} branch`]
    .filter(Boolean)
    .join(" · ");
}
