import type { Env } from "../types";
import {
  findRegistration,
  insertRegistration,
  limitRegistrations,
  type PublicClientMetadata,
} from "../registry/oauth-clients";
import { CONNECTOR_SCOPES } from "./connector";
import { isSsrfTarget } from "./policy";
import {
  HttpError,
  isWellFormedUnicode,
  json,
  now,
  random,
  readText,
} from "./primitives";

export const REGISTRATION_BODY_LIMIT = 8 * 1024;
export const CIMD_BODY_LIMIT = 8 * 1024;
const MAX_URL_LENGTH = 2048;
const MAX_NAME_LENGTH = 120;
const MAX_REDIRECT_URIS = 8;
const CIMD_TTL = 60;
const CIMD_CACHE_LIMIT = 128;
const CIMD_IN_FLIGHT_LIMIT = 16;
const CIMD_TENANT_IN_FLIGHT_LIMIT = 4;
const DYNAMIC_PREFIX = "mcp-dcr-";
const GRANT_TYPES = ["authorization_code", "refresh_token"];
const LOOPBACKS = new Set(["127.0.0.1", "[::1]", "localhost"]);

export type ExternalClientKind = "dynamic" | "cimd";
export interface ExternalClientBinding {
  kind: ExternalClientKind;
  name: string;
}

/** Host-owned, address-pinned HTTPS GET. The transport bounds the response and honors the deadline. */
export type CimdFetch = (url: string, signal: AbortSignal) => Promise<Response>;

function parseClientUrl(text: unknown) {
  if (
    typeof text !== "string" ||
    text.length > MAX_URL_LENGTH ||
    /[\s\\#*\p{Cc}]/u.test(text) ||
    !isWellFormedUnicode(text)
  )
    return undefined;
  const match = /^https?:\/\/([^/?]+)(.*)$/u.exec(text);
  if (!match || match[1].includes("@")) return undefined;
  try {
    const url = new URL(text);
    if (!url.hostname || url.port === "0") return undefined;
    return { url, authority: match[1], suffix: match[2] };
  } catch {
    return undefined;
  }
}

function parseRedirect(text: unknown) {
  const parsed = parseClientUrl(text);
  if (!parsed) return undefined;
  if (parsed.url.protocol === "https:") return parsed;
  // Require an actual loopback spelling before URL normalization. Only the
  // port may vary, and path/query matching is performed on the original text.
  const host = parsed.authority.replace(/:\d+$/, "");
  if (!LOOPBACKS.has(host) || parsed.url.hostname !== host) return undefined;
  return parsed;
}

export function externalRedirectMatches(
  client: PublicClientMetadata,
  redirect: string,
) {
  const actual = parseRedirect(redirect);
  if (!actual) return false;
  if (actual.url.protocol === "https:")
    return client.redirectUris.includes(redirect);
  return client.redirectUris.some((uri) => {
    const expected = parseRedirect(uri);
    return (
      expected?.url.protocol === "http:" &&
      expected.url.hostname === actual.url.hostname &&
      expected.suffix === actual.suffix
    );
  });
}

export function isDynamicClientId(id: string) {
  return (
    id.startsWith(DYNAMIC_PREFIX) &&
    /^[\w-]{43}$/.test(id.slice(DYNAMIC_PREFIX.length))
  );
}

function allowedCimdHosts(env: Env) {
  return (env.CIMD_ALLOWED_HOSTS || "")
    .split(",")
    .map((host) => host.trim().toLowerCase())
    .filter((host) => {
      if (!host || isSsrfTarget(host)) return false;
      try {
        // Require a bare, literal hostname (or bracketed IP), with no suffix rules.
        return new URL("https://" + host).hostname === host;
      } catch {
        return false;
      }
    });
}

function allowedCimdOrigins(env: Env) {
  return (env.CIMD_ALLOWED_ORIGINS || "").split(",").flatMap((value) => {
    const origin = value.trim();
    const parsed = parseClientUrl(origin);
    return parsed?.url.protocol === "https:" &&
      parsed.url.origin === origin &&
      !isSsrfTarget(parsed.url.hostname)
      ? [origin]
      : [];
  });
}

export function cimdAdvertised(env: Env, issuer: string) {
  return (
    env.CIMD_ADVERTISED_ISSUER === issuer &&
    typeof env.CIMD_FETCH === "function" &&
    (allowedCimdHosts(env).length > 0 || allowedCimdOrigins(env).length > 0)
  );
}

export function isAllowedCimdId(env: Env, id: string) {
  const parsed = parseClientUrl(id);
  return (
    typeof env.CIMD_FETCH === "function" &&
    parsed?.url.protocol === "https:" &&
    parsed.url.pathname !== "/" &&
    ((!parsed.url.port &&
      allowedCimdHosts(env).includes(parsed.url.hostname)) ||
      allowedCimdOrigins(env).includes(parsed.url.origin))
  );
}

function parseMetadata(input: unknown): PublicClientMetadata {
  if (!input || typeof input !== "object" || Array.isArray(input))
    throw new HttpError(400, "invalid_client_metadata");
  const fields = input as Record<string, unknown>;
  const { redirect_uris: redirects, client_name: name, scope } = fields;
  if (
    !Array.isArray(redirects) ||
    !redirects.length ||
    redirects.length > MAX_REDIRECT_URIS ||
    redirects.some((uri) => !parseRedirect(uri)) ||
    new Set(redirects).size !== redirects.length
  )
    throw new HttpError(400, "invalid_redirect_uri");
  if (
    fields.token_endpoint_auth_method !== "none" ||
    Object.hasOwn(fields, "client_secret") ||
    (name !== undefined &&
      (typeof name !== "string" ||
        !name.trim() ||
        name.length > MAX_NAME_LENGTH ||
        /[\p{Cc}\p{Cf}]/u.test(name) ||
        !isWellFormedUnicode(name)))
  )
    throw new HttpError(400, "invalid_client_metadata");
  const grants = fields.grant_types;
  const responses = fields.response_types;
  if (
    (grants !== undefined &&
      (!Array.isArray(grants) ||
        grants.length > GRANT_TYPES.length ||
        !grants.includes("authorization_code") ||
        new Set(grants).size !== grants.length ||
        grants.some((grant) => !GRANT_TYPES.includes(grant)))) ||
    (responses !== undefined &&
      (!Array.isArray(responses) ||
        responses.length !== 1 ||
        responses[0] !== "code"))
  )
    throw new HttpError(400, "invalid_client_metadata");
  if (scope !== undefined && (typeof scope !== "string" || scope.length > 128))
    throw new HttpError(400, "invalid_client_metadata");
  const scopes =
    scope === undefined
      ? CONNECTOR_SCOPES
      : [...new Set(scope.trim().split(/ +/))];
  if (scopes.some((item) => !CONNECTOR_SCOPES.includes(item)))
    throw new HttpError(400, "invalid_client_metadata");
  return {
    ...(name === undefined ? {} : { name: name.trim() }),
    redirectUris: redirects,
    scopes,
  };
}

function isJson(message: Request | Response) {
  return (
    message.headers
      .get("Content-Type")
      ?.split(";", 1)[0]
      .trim()
      .toLowerCase() === "application/json"
  );
}

export async function registerClient(
  request: Request,
  env: Env,
  peer?: string,
) {
  if (!env.DB || !peer || peer.length > 64)
    throw new HttpError(503, "registration_unavailable");
  await limitRegistrations(env.DB, peer);
  if (!isJson(request)) throw new HttpError(400, "invalid_client_metadata");
  let input: unknown;
  try {
    input = JSON.parse(await readText(request, REGISTRATION_BODY_LIMIT, true));
  } catch (error) {
    if (error instanceof HttpError) throw error;
    throw new HttpError(400, "invalid_client_metadata");
  }
  const metadata = parseMetadata(input);
  const clientId = DYNAMIC_PREFIX + random(32);
  await insertRegistration(env.DB, clientId, metadata, peer);
  return json(
    {
      client_id: clientId,
      ...(metadata.name !== undefined ? { client_name: metadata.name } : {}),
      client_id_issued_at: now(),
      redirect_uris: metadata.redirectUris,
      token_endpoint_auth_method: "none",
      grant_types: GRANT_TYPES,
      response_types: ["code"],
      scope: metadata.scopes.join(" "),
    },
    201,
  );
}

interface CimdCache {
  entries: Map<string, { value: PublicClientMetadata; expires: number }>;
  pending: Map<string, { tenant: string; load: Promise<PublicClientMetadata> }>;
}
const cimdCaches = new WeakMap<CimdFetch, CimdCache>();

async function fetchCimd(transport: CimdFetch, id: string) {
  const controller = new AbortController();
  const { signal } = controller;
  const timer = setTimeout(() => controller.abort(), 5000);
  let response: Response | undefined;
  const load = async () => {
    response = await transport(id, signal);
    signal.throwIfAborted();
    const encoding = response.headers.get("Content-Encoding");
    if (
      response.status !== 200 ||
      !isJson(response) ||
      (encoding !== null && encoding.toLowerCase() !== "identity")
    )
      throw new Error("invalid_metadata_response");
    const document = JSON.parse(
      await readText(response, CIMD_BODY_LIMIT, true),
    );
    if (document?.client_id !== id) throw new Error("client_id_mismatch");
    return parseMetadata(document);
  };
  try {
    return await Promise.race([
      load(),
      new Promise<never>((_resolve, reject) => {
        signal.addEventListener("abort", () => reject(signal.reason), {
          once: true,
        });
      }),
    ]);
  } catch {
    if (response?.body && !response.body.locked)
      void response.body.cancel().catch(() => undefined);
    throw new HttpError(400, "invalid_client_metadata");
  } finally {
    clearTimeout(timer);
    controller.abort();
  }
}

async function resolveCimd(transport: CimdFetch, id: string, tenant: string) {
  let cache = cimdCaches.get(transport);
  if (!cache) {
    cache = { entries: new Map(), pending: new Map() };
    cimdCaches.set(transport, cache);
  }
  const { entries, pending } = cache;
  const entry = entries.get(id);
  if (entry && entry.expires > now()) return entry.value;
  entries.delete(id);
  const existing = pending.get(id);
  if (existing) return existing.load;
  if (
    pending.size >= CIMD_IN_FLIGHT_LIMIT ||
    [...pending.values()].filter((lookup) => lookup.tenant === tenant).length >=
      CIMD_TENANT_IN_FLIGHT_LIMIT
  )
    throw new HttpError(503, "client_metadata_unavailable");
  const load = fetchCimd(transport, id);
  pending.set(id, { tenant, load });
  try {
    const value = await load;
    if (entries.size >= CIMD_CACHE_LIMIT)
      entries.delete(entries.keys().next().value!);
    entries.set(id, { value, expires: now() + CIMD_TTL });
    return value;
  } finally {
    pending.delete(id);
  }
}

export async function resolveExternalClient(
  env: Env,
  id: string,
  kind: ExternalClientKind,
  tenant: string,
) {
  if (kind === "dynamic") {
    if (!isDynamicClientId(id) || !env.DB) return undefined;
    return findRegistration(env.DB, id);
  }
  if (kind === "cimd" && env.CIMD_FETCH && isAllowedCimdId(env, id))
    return resolveCimd(env.CIMD_FETCH, id, tenant);
  return undefined;
}

export function externalClientName(client: PublicClientMetadata, id: string) {
  return (
    client.name ??
    (isDynamicClientId(id)
      ? id
      : new URL(id).hostname.slice(0, MAX_NAME_LENGTH))
  );
}
