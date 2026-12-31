import type { Env } from "../types";
import type { ExternalClientBinding } from "./oauth-clients";
import { HttpError } from "./primitives";

export const CONNECTOR_ACCESS_TTL = 300;
export const CONNECTOR_MIN_REFRESH_INTERVAL = 60;
export const CONNECTOR_GRANT_TTL = 30 * 86400;
// Allows a refresh every four minutes for the lifetime of a family.
export const CONNECTOR_MAX_ROTATIONS = 12_000;
export const CONNECTOR_ACCESS_PREFIX = "mca2";
export const CONNECTOR_REFRESH_PREFIX = "mcr2";
export const CONNECTOR_REVIEW_PATH = "/oauth/connector-approval";
export const CONNECTOR_SCOPES = ["secrets:proxy", "secrets:read"];
export const CONNECTOR_SIGN_IN_QUERY = "?connector_resume=1&";

export function connectorAuthorizationPath(value?: string | null) {
  if (
    value?.startsWith("/oauth/authorize?") &&
    value.length <= 12 * 1024 &&
    !/[#\p{Cc}]/u.test(value)
  ) {
    const { search } = new URL(value, "https://local.invalid");
    if (search) return "/oauth/authorize" + search;
  }
}

export function oauthClient(env: Env, clientId: string) {
  let clients: unknown;
  try {
    clients = JSON.parse(env.OAUTH_CLIENTS || "{}");
  } catch {
    throw new HttpError(503, "oauth_clients_unconfigured");
  }
  if (!clients || typeof clients !== "object" || Array.isArray(clients))
    throw new HttpError(503, "oauth_clients_unconfigured");
  if (!Object.hasOwn(clients, clientId)) return undefined;
  const client = (clients as Record<string, unknown>)[clientId] as {
    connector?: unknown;
    name?: unknown;
    redirectUris?: unknown;
  } | null;
  if (!Array.isArray(client?.redirectUris)) return undefined;
  return {
    connector: client.connector === true,
    name:
      typeof client.name === "string" && client.name.trim()
        ? client.name
        : clientId,
    redirectUris: client.redirectUris as unknown[],
  };
}

export interface ConnectorGrant {
  clientId: string;
  externalClient?: ExternalClientBinding;
  redirectUri: string;
  tenant: string;
  audience: string;
  epoch: number;
  exp: number;
  lastIssuedAt?: number;
  rotationCount?: number;
  scopes: string[];
  aliases: string[];
  policyBindings: Record<string, string>;
  policyRevisions: Record<string, string>;
}

export interface ConnectorApproval {
  id: string;
  grantId: string;
  alias: string;
  revision: string;
  origin: string;
  method: string;
  /** "release": the client may receive the key itself. Absent: it may send requests. */
  kind?: "release";
  status: "pending" | "approved" | "denied";
}
