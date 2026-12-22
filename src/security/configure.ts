/**
 * Configure CLI logins (`secrets:configure`).
 *
 * A rolling CLI login may carry a narrow right to create (never edit, widen or delete) aliases
 * and vault links from the owner's own machine. The owner grants it explicitly on the approval
 * page and, in the same form, fixes what it can reach:
 *
 * - `hosts`: the exact destination hostnames a created alias may name. No wildcard, no IP
 *   literal, no port, no userinfo, no trailing dot and no punycode (`xn--`) label, compared
 *   exactly after lowercasing. A created alias may use GET/HEAD only, unless the host is also in
 *   `writeHosts`.
 * - `bindable`: the existing vault items (connection id + item reference) the login may bind to
 *   a new alias. Empty means the login can only create aliases for a new value it supplies.
 *
 * These limits live on the rolling login family and cannot be changed from the CLI. The broker
 * enforces them inside the authority transaction, so a stolen configure login can only add
 * aliases that send owner-listed items, or values it supplied itself, to owner-listed hosts.
 */
import type { SecretPolicy } from "../types";
import { HttpError } from "./primitives";
import { isSsrfTarget } from "./policy";

export const CONFIGURE_SCOPE = "secrets:configure";
export const RELEASE_SCOPE = "secrets:release";
export const CONFIGURE_MAX_HOSTS = 20;
export const CONFIGURE_MAX_ITEMS = 50;
/** Methods a configure login may grant without an owner write tick for the host. */
export const CONFIGURE_READ_METHODS = ["GET", "HEAD"];
/** Credential sinks a configure login may choose; query and body sinks stay dashboard-only. */
export const CONFIGURE_INJECTIONS = ["bearer", "header", "basic"];

export interface ConfigureGrant {
  /** Exact lowercase hostnames, sorted and distinct. */
  hosts: string[];
  /** Hosts (a subset of `hosts`) for which the owner also allowed write methods. */
  writeHosts: string[];
  /** Existing vault items this login may bind to a new alias. */
  bindable: Array<{ connectionId: string; item: string }>;
}

/** Raw owner input from the approval form, before the authority resolves connection names. */
export interface ConfigureRequest {
  hosts: string[];
  writeHosts: string[];
  items: Array<{ connection: string; item: string }>;
}

/**
 * Canonical form of a configure destination host, or null when it is not an exact public DNS
 * name. Lowercasing is the only normalisation: everything else that could make two spellings
 * reach different places (IDN, punycode, trailing dot, ports, userinfo, IP literals) is refused.
 */
export function canonicalConfigureHost(input: unknown): string | null {
  if (typeof input !== "string") return null;
  const host = input.toLowerCase();
  if (
    !host ||
    host.length > 253 ||
    // ASCII letters, digits, hyphen and dot only: rejects IDN, userinfo (@), ports (:), IPv6
    // literals ([ ]), wildcards (*), paths, whitespace and control characters.
    !/^[a-z0-9.-]+$/.test(host) ||
    host.startsWith(".") ||
    host.endsWith(".")
  )
    return null;
  const labels = host.split(".");
  if (labels.length < 2) return null;
  for (const label of labels) {
    if (
      !label ||
      label.length > 63 ||
      label.startsWith("-") ||
      label.endsWith("-") ||
      // Punycode labels can spell look-alikes of an allowlisted name.
      /^xn--/.test(label) ||
      // Any other reserved ACE-style prefix (two letters then two hyphens).
      /^[a-z0-9]{2}--/.test(label)
    )
      return null;
  }
  // A numeric top label is an IPv4 literal or a numeric shorthand of one (for example 0x7f.1).
  if (/^[0-9]+$/.test(labels.at(-1)!) || /^0x/.test(labels.at(-1)!))
    return null;
  if (isSsrfTarget(host)) return null;
  return host;
}

function splitList(value: unknown): string[] {
  if (value === undefined || value === null) return [];
  if (Array.isArray(value)) return value.map(String);
  return String(value)
    .split(/[\s,]+/)
    .filter(Boolean);
}

/**
 * Parse the approval form's configure fields. Returns undefined when the owner did not tick the
 * explicit configure box (the default), so the scope is then dropped from the login.
 */
export function parseConfigureForm(
  input: Record<string, unknown>,
): ConfigureRequest | undefined {
  const ticked = input.configure;
  if (ticked !== true && ticked !== "on" && ticked !== "true") return undefined;
  const hosts = splitList(input.configure_hosts);
  const writeHosts = splitList(input.configure_write_hosts);
  const rawItems = input.configure_items;
  const lines = Array.isArray(rawItems)
    ? rawItems.map(String)
    : String(rawItems ?? "").split(/\r?\n/);
  const items: ConfigureRequest["items"] = [];
  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    const parts = trimmed.split(/\s+/);
    if (parts.length !== 2) throw new HttpError(400, "invalid_configure_item");
    items.push({ connection: parts[0], item: parts[1] });
  }
  return { hosts, writeHosts, items };
}

/**
 * Validate the owner's configure request and resolve connection names to ids. Every refusal is a
 * 400: the owner sees it on the approval page and nothing is approved.
 */
export function resolveConfigureGrant(
  request: unknown,
  connections: Array<{ id: string; alias: string }>,
): ConfigureGrant {
  const value = request as ConfigureRequest;
  if (
    !value ||
    typeof value !== "object" ||
    !Array.isArray(value.hosts) ||
    !Array.isArray(value.writeHosts) ||
    !Array.isArray(value.items)
  )
    throw new HttpError(400, "invalid_configure_grant");
  if (!value.hosts.length || value.hosts.length > CONFIGURE_MAX_HOSTS)
    throw new HttpError(400, "invalid_configure_hosts");
  const hosts = new Set<string>();
  for (const raw of value.hosts) {
    const host = canonicalConfigureHost(raw);
    if (!host) throw new HttpError(400, "invalid_configure_hosts");
    hosts.add(host);
  }
  const writeHosts = new Set<string>();
  for (const raw of value.writeHosts) {
    const host = canonicalConfigureHost(raw);
    if (!host || !hosts.has(host))
      throw new HttpError(400, "invalid_configure_hosts");
    writeHosts.add(host);
  }
  if (value.items.length > CONFIGURE_MAX_ITEMS)
    throw new HttpError(400, "invalid_configure_item");
  const bindable: ConfigureGrant["bindable"] = [];
  const seen = new Set<string>();
  for (const entry of value.items) {
    if (
      !entry ||
      typeof entry.connection !== "string" ||
      typeof entry.item !== "string" ||
      !entry.item ||
      entry.item.length > 1024 ||
      /[\s\u0000-\u001f\u007f]/.test(entry.item)
    )
      throw new HttpError(400, "invalid_configure_item");
    const matches = connections.filter(
      (connection) =>
        connection.id === entry.connection ||
        connection.alias === entry.connection,
    );
    if (matches.length !== 1)
      throw new HttpError(400, "invalid_configure_item");
    const key = JSON.stringify([matches[0].id, entry.item]);
    if (seen.has(key)) continue;
    seen.add(key);
    bindable.push({ connectionId: matches[0].id, item: entry.item });
  }
  return {
    hosts: [...hosts].sort(),
    writeHosts: [...writeHosts].sort(),
    bindable,
  };
}

/** Keys a configure login may set on a new alias. Everything else stays dashboard-only. */
const CONFIGURE_POLICY_KEYS = new Set([
  "alias",
  "description",
  "allowedDomains",
  "allowedMethods",
  "pathPatterns",
  "injectionType",
  "headerName",
  "username",
  "secretId",
  "connectionId",
]);

/**
 * Check a validated alias draft against a configure login's limits. The draft must already have
 * passed `validatePolicy`, which canonicalises its shape; this decides only whether this login
 * may create it. Throws 403 with a specific code on refusal.
 */
export function checkConfigurePolicy(
  policy: SecretPolicy,
  grant: ConfigureGrant,
  mode: "item" | "new_value",
): void {
  for (const [key, value] of Object.entries(policy))
    if (value !== undefined && !CONFIGURE_POLICY_KEYS.has(key))
      throw new HttpError(403, "configure_field_forbidden");
  if (!CONFIGURE_INJECTIONS.includes(policy.injectionType))
    throw new HttpError(403, "configure_injection_forbidden");
  if (!policy.allowedDomains.length)
    throw new HttpError(403, "configure_destination_forbidden");
  for (const domain of policy.allowedDomains) {
    const host = canonicalConfigureHost(domain);
    // Exact match only: validatePolicy lowercased the draft, so any other difference (a
    // subdomain, a wildcard, a trailing dot, a look-alike) is a different host.
    if (!host || host !== domain || !grant.hosts.includes(host))
      throw new HttpError(403, "configure_destination_forbidden");
  }
  if (
    policy.allowedMethods.some(
      (method) =>
        !CONFIGURE_READ_METHODS.includes(method) &&
        policy.allowedDomains.some(
          (domain) => !grant.writeHosts.includes(domain),
        ),
    )
  )
    throw new HttpError(403, "configure_method_forbidden");
  if (
    !Array.isArray(policy.pathPatterns) ||
    !policy.pathPatterns.some((pattern) => pattern.startsWith("/"))
  )
    throw new HttpError(403, "configure_path_required");
  if (!policy.connectionId || !policy.secretId)
    throw new HttpError(403, "configure_item_forbidden");
  if (
    mode === "item" &&
    !grant.bindable.some(
      (entry) =>
        entry.connectionId === policy.connectionId &&
        entry.item === policy.secretId,
    )
  )
    throw new HttpError(403, "configure_item_forbidden");
}
