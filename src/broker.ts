import type {
  BackgroundContext,
  Env,
  Principal,
  Proof,
  ProxyRequestParams,
  SecretPolicy,
} from "./types";
import { SECRET_BODY_PLACEHOLDER } from "./constants";
import { authority } from "./state/authority-kernel";
import type { Envelope } from "./vaults/encryption";
import type { VaultConnection } from "./types";
import { resolveSecret } from "./vaults/manager";
import { hash, HttpError, readText, random } from "./security/primitives";
import {
  allowResponseFields,
  CREDENTIAL_NAME,
  fullJsonResponse,
} from "./security/sanitizer";
import { isSsrfTarget, validateRequestPolicy } from "./security/policy";
import { pinnedFetch } from "./security/pinned-fetch";
import { CONNECTOR_REVIEW_PATH } from "./security/connector";

const UNSUPPORTED_TRANSPORT_HEADERS =
  /^(connection|keep-alive|proxy-connection|proxy-authenticate|te|trailer|upgrade|expect)$/i;
const HTTP_FIELD_NAME = /^[!#$%&'*+.^_`|~0-9A-Za-z-]{1,80}$/;
const BROKER_CONTROLLED_ENCODING_HEADERS =
  /^(accept-encoding|content-encoding)$/i;
type BodyTemplate = {
  body: unknown;
  slots: Record<string, "string" | "number" | "boolean">;
};
export type BrokerPolicy = SecretPolicy & {
  body_templates?: Record<string, BodyTemplate>;
  response_fields?: string[] | "status_only" | "full_json";
};
export type AuthorizedProxy = {
  intentRecorded?: true;
  policy: BrokerPolicy;
  vault: Envelope | null;
  connection?: (VaultConnection & { envelope: Envelope }) | null;
};

function isSupportedHeaderValue(value: string): boolean {
  if (
    value !== value.trim() ||
    /[\u0000-\u0008\u000a-\u001f\u007f]/.test(value)
  )
    return false;
  for (const character of value) {
    const codePoint = character.codePointAt(0);
    if (codePoint === undefined || codePoint > 0x7e) return false;
  }
  return true;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return !!value && typeof value === "object" && !Array.isArray(value);
}

const NAME = /^[A-Za-z][A-Za-z0-9_-]{0,63}$/;
const SLOT = /^\{\{slot:([A-Za-z][A-Za-z0-9_-]{0,63})\}\}$/;

// Substitutions are whole JSON values. Agent input is never parsed as template
// syntax, used as an object key, or interpolated into a JSON string.
function renderTemplate(
  template: BodyTemplate,
  values?: Record<string, unknown>,
) {
  const invalid = (): never => {
    throw new HttpError(400, "invalid_body_template");
  };
  if (
    !isRecord(template) ||
    Object.keys(template).some((k) => k !== "body" && k !== "slots") ||
    !isRecord(template.body) ||
    !isRecord(template.slots)
  )
    return invalid();
  const slots = Object.entries(template.slots);
  if (
    slots.length > 32 ||
    slots.some(
      ([name, type]) =>
        !NAME.test(name) || !["string", "number", "boolean"].includes(type),
    )
  )
    return invalid();
  if (
    values &&
    (Object.keys(values).length !== slots.length ||
      slots.some(
        ([name, type]) =>
          !Object.hasOwn(values, name) ||
          typeof values[name] !== type ||
          (type === "number" && !Number.isFinite(values[name])),
      ))
  )
    throw new HttpError(400, "invalid_template_slots");

  let markers = 0;
  const used = new Set<string>();
  const body = JSON.stringify(template.body, (key, value) => {
    if (key.includes("{{")) return invalid();
    if (value === SECRET_BODY_PLACEHOLDER) markers++;
    else if (typeof value === "string" && value.includes("{{")) {
      const name = SLOT.exec(value)?.[1];
      if (!name || !Object.hasOwn(template.slots, name)) return invalid();
      used.add(name);
      return values ? values[name] : value;
    }
    return value;
  });
  if (markers !== 1 || used.size !== slots.length) return invalid();
  return body;
}

// Also check stored policies on use, including policies predating these rules.
function validateBrokerRules(policy: BrokerPolicy) {
  const { body_templates, response_fields, injectionType } = policy;
  if (
    (injectionType === "body_placeholder" ||
      policy.allowedMethods.some((method) => method !== "GET")) &&
    (!Array.isArray(policy.pathPatterns) ||
      !policy.pathPatterns.some((path) => path.startsWith("/")))
  )
    throw new HttpError(400, "path_policy_required");
  if (injectionType === "body_placeholder") {
    if (
      !isRecord(body_templates) ||
      !Object.keys(body_templates).length ||
      Object.keys(body_templates).length > 20
    )
      throw new HttpError(400, "body_templates_required");
    for (const [name, template] of Object.entries(body_templates)) {
      if (!NAME.test(name)) throw new HttpError(400, "invalid_body_template");
      renderTemplate(template);
    }
  } else if (body_templates !== undefined) {
    throw new HttpError(400, "invalid_body_template");
  }
  if (
    response_fields !== undefined &&
    response_fields !== "status_only" &&
    response_fields !== "full_json" &&
    (!Array.isArray(response_fields) ||
      !response_fields.length ||
      response_fields.length > 64 ||
      response_fields.some(
        (field) =>
          typeof field !== "string" ||
          !NAME.test(field) ||
          CREDENTIAL_NAME.test(field),
      ))
  )
    throw new HttpError(400, "invalid_response_fields");
}

export function validatePolicy(input: unknown): BrokerPolicy {
  const p = input as BrokerPolicy;
  if (
    !p ||
    !/^[A-Z][A-Z0-9_]{0,63}$/.test(p.alias) ||
    typeof p.description !== "string" ||
    p.description.length > 512 ||
    !Array.isArray(p.allowedDomains) ||
    !p.allowedDomains.length ||
    p.allowedDomains.length > 20 ||
    !Array.isArray(p.allowedMethods) ||
    !p.allowedMethods.length ||
    p.allowedMethods.some(
      (method) =>
        !["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"].includes(
          method,
        ),
    ) ||
    !["bearer", "header", "basic", "query_param", "body_placeholder"].includes(
      p.injectionType,
    )
  )
    throw new HttpError(400, "invalid_policy");
  for (const domain of p.allowedDomains) {
    if (
      typeof domain !== "string" ||
      domain.length > 253 ||
      !/^([a-z0-9-]+\.)+[a-z0-9-]+$/i.test(domain.replace(/^\*\./, "")) ||
      isSsrfTarget(domain.replace(/^\*\./, ""))
    )
      throw new HttpError(400, "invalid_policy_domain");
  }
  if (
    p.pathPatterns &&
    (!Array.isArray(p.pathPatterns) ||
      p.pathPatterns.length > 20 ||
      p.pathPatterns.some(
        (pattern) =>
          typeof pattern !== "string" ||
          pattern.length > 256 ||
          !/^!?\//.test(pattern),
      ))
  )
    throw new HttpError(400, "invalid_path_policy");
  if (
    p.headerName &&
    (!HTTP_FIELD_NAME.test(p.headerName) ||
      UNSUPPORTED_TRANSPORT_HEADERS.test(p.headerName) ||
      BROKER_CONTROLLED_ENCODING_HEADERS.test(p.headerName) ||
      /^(host|connection|content-length|transfer-encoding|cookie|proxy-authorization)$/i.test(
        p.headerName,
      ))
  )
    throw new HttpError(400, "invalid_auth_header");
  if (p.injectionType === "header" && !p.headerName)
    throw new HttpError(400, "auth_header_required");
  if (
    p.injectionType === "query_param" &&
    !/^[A-Za-z0-9_-]{1,80}$/.test(p.queryParamName || "")
  )
    throw new HttpError(400, "invalid_auth_parameter");
  if (p.secretId && (typeof p.secretId !== "string" || p.secretId.length > 256))
    throw new HttpError(400, "invalid_secret_reference");
  if (
    p.connectionId &&
    (typeof p.connectionId !== "string" ||
      !/^[A-Za-z0-9_-]{20,64}$/.test(p.connectionId))
  )
    throw new HttpError(400, "invalid_vault_connection");
  if (p.connectionId && !p.secretId)
    throw new HttpError(400, "explicit_secret_reference_required");
  if (p.findSelector !== undefined) {
    const selector = p.findSelector;
    const commonInvalid =
      !selector ||
      typeof selector !== "object" ||
      Array.isArray(selector) ||
      typeof selector.title !== "string" ||
      !selector.title.trim() ||
      selector.title.length > 128 ||
      /[\u0000-\u001f\u007f]/.test(selector.title);
    const legacyInvalid =
      selector?.kind === undefined &&
      (Object.keys(selector || {}).some(
        (key) => key !== "title" && key !== "fieldId",
      ) ||
        (selector?.fieldId !== undefined &&
          (typeof selector.fieldId !== "string" ||
            !selector.fieldId ||
            selector.fieldId.length > 256 ||
            /[\u0000-\u001f\u007f]/.test(selector.fieldId))));
    const loginInvalid =
      selector?.kind === "login_lookup" &&
      (Object.keys(selector).some(
        (key) =>
          ![
            "kind",
            "title",
            "username",
            "uris",
            "fieldId",
            "fieldPath",
          ].includes(key),
      ) ||
        typeof selector.username !== "string" ||
        !selector.username.trim() ||
        selector.username.length > 512 ||
        /[\u0000-\u001f\u007f]/.test(selector.username) ||
        !Array.isArray(selector.uris) ||
        selector.uris.length < 1 ||
        selector.uris.length > 16 ||
        selector.uris.some(
          (uri) =>
            typeof uri !== "string" ||
            !uri.trim() ||
            uri.length > 2048 ||
            /[\u0000-\u001f\u007f]/.test(uri),
        ) ||
        new Set(selector.uris).size !== selector.uris.length ||
        typeof selector.fieldId !== "string" ||
        !selector.fieldId.trim() ||
        selector.fieldId.length > 256 ||
        /[\u0000-\u001f\u007f]/.test(selector.fieldId) ||
        (selector.fieldPath !== undefined &&
          (typeof selector.fieldPath !== "string" ||
            !selector.fieldPath.trim() ||
            selector.fieldPath.length > 256 ||
            /[\u0000-\u001f\u007f]/.test(selector.fieldPath))));
    if (
      commonInvalid ||
      (selector.kind !== undefined && selector.kind !== "login_lookup") ||
      (selector.kind === undefined ? legacyInvalid : loginInvalid) ||
      !p.connectionId ||
      !p.secretId
    )
      throw new HttpError(400, "invalid_find_selector");
  }
  if (
    p.secretWrite !== undefined &&
    (!p.secretWrite ||
      typeof p.secretWrite !== "object" ||
      Array.isArray(p.secretWrite) ||
      Object.keys(p.secretWrite).some(
        (key) => key !== "create" && key !== "update" && key !== "delete",
      ) ||
      Object.values(p.secretWrite).some(
        (value) => typeof value !== "boolean",
      ) ||
      (!p.secretWrite.create &&
        !p.secretWrite.update &&
        !p.secretWrite.delete) ||
      !p.connectionId ||
      !p.secretId)
  )
    throw new HttpError(400, "invalid_secret_write_policy");
  const release = validateReleasePolicy(p.release);
  if (p.agentRelease !== undefined && typeof p.agentRelease !== "boolean")
    throw new HttpError(400, "invalid_release_policy");
  validateBrokerRules(p);
  return {
    alias: p.alias,
    description: p.description,
    allowedDomains: p.allowedDomains.map((domain) => domain.toLowerCase()),
    allowedMethods: p.allowedMethods,
    pathPatterns: p.pathPatterns,
    injectionType: p.injectionType,
    headerName: p.headerName,
    username: p.username,
    queryParamName: p.queryParamName,
    secretId: p.secretId,
    connectionId: p.connectionId,
    findSelector: p.findSelector,
    secretWrite: p.secretWrite,
    body_templates: p.body_templates,
    response_fields: p.response_fields,
    release,
    ...(p.agentRelease && { agentRelease: true as const }),
  };
}
const CLOUDFLARE_ID = /^[0-9a-f]{32}$/;
/**
 * Owner opt-in for CI credential release. Static releases hand out the stored value; a
 * cloudflare-mint release uses the stored value as a parent token to mint a short-lived child
 * with exactly the listed account, permission groups and resources.
 */
export function validateReleasePolicy(
  input: unknown,
): SecretPolicy["release"] | undefined {
  if (input === undefined) return undefined;
  const invalid = (): never => {
    throw new HttpError(400, "invalid_release_policy");
  };
  if (!isRecord(input)) return invalid();
  if (
    Object.keys(input).some(
      (key) => !["kind", "maxTtlSeconds", "mint"].includes(key),
    ) ||
    (input.kind !== "static" && input.kind !== "cloudflare-mint") ||
    !Number.isSafeInteger(input.maxTtlSeconds) ||
    (input.maxTtlSeconds as number) < 60 ||
    (input.maxTtlSeconds as number) > 900
  )
    return invalid();
  if (input.kind === "static") {
    if (input.mint !== undefined) return invalid();
    return { kind: "static", maxTtlSeconds: input.maxTtlSeconds as number };
  }
  const mint = input.mint;
  if (
    !isRecord(mint) ||
    Object.keys(mint).some(
      (key) => !["accountId", "permissionGroups", "resources"].includes(key),
    ) ||
    typeof mint.accountId !== "string" ||
    !CLOUDFLARE_ID.test(mint.accountId) ||
    !Array.isArray(mint.permissionGroups) ||
    !mint.permissionGroups.length ||
    mint.permissionGroups.length > 20 ||
    mint.permissionGroups.some(
      (group) => typeof group !== "string" || !CLOUDFLARE_ID.test(group),
    ) ||
    new Set(mint.permissionGroups).size !== mint.permissionGroups.length ||
    !isRecord(mint.resources) ||
    !Object.keys(mint.resources).length ||
    Object.keys(mint.resources).length > 20 ||
    Object.entries(mint.resources).some(
      ([key, value]) =>
        key.length > 256 ||
        !/^com\.cloudflare\.[a-z0-9_.*-]+$/.test(key) ||
        // Never an account-wide or user-wide wildcard reaching another account.
        !key.includes(mint.accountId as string) ||
        value !== "*",
    )
  )
    return invalid();
  return {
    kind: "cloudflare-mint",
    maxTtlSeconds: input.maxTtlSeconds as number,
    mint: {
      accountId: mint.accountId,
      permissionGroups: [...(mint.permissionGroups as string[])],
      resources: { ...(mint.resources as Record<string, string>) },
    },
  };
}
export function normalize(input: unknown): ProxyRequestParams {
  const p = input as ProxyRequestParams;
  if (
    !p ||
    typeof p.secret_alias !== "string" ||
    !/^[A-Za-z][A-Za-z0-9_]{0,63}$/.test(p.secret_alias) ||
    typeof p.url !== "string" ||
    p.url.length > 4096 ||
    (p.method !== undefined && typeof p.method !== "string") ||
    (p.response_mode !== undefined && p.response_mode !== "git")
  )
    throw new HttpError(400, "invalid_proxy_request");
  let url: URL;
  try {
    url = new URL(p.url);
  } catch {
    throw new HttpError(400, "invalid_url");
  }
  if (
    url.protocol !== "https:" ||
    url.username ||
    url.password ||
    url.hash ||
    (url.port && url.port !== "443") ||
    isSsrfTarget(url.hostname) ||
    /%(2f|5c|2e|25)/i.test(url.pathname)
  )
    throw new HttpError(403, "unsafe_target");
  if (
    p.headers &&
    (typeof p.headers !== "object" ||
      Array.isArray(p.headers) ||
      Object.keys(p.headers).length > 32 ||
      Object.entries(p.headers).some(
        ([key, value]) =>
          typeof value !== "string" ||
          value.length > 4096 ||
          !HTTP_FIELD_NAME.test(key) ||
          !isSupportedHeaderValue(value) ||
          UNSUPPORTED_TRANSPORT_HEADERS.test(key) ||
          /^(authorization|proxy-authorization|cookie|host|connection|content-length|transfer-encoding|forwarded|x-forwarded-.*|cf-.*|sec-.*|x-api-key|api-key)$/i.test(
            key,
          ),
      ))
  )
    throw new HttpError(400, "invalid_headers");
  if (
    p.headers &&
    Object.keys(p.headers).some((key) => /^accept-encoding$/i.test(key))
  )
    throw new HttpError(400, "unsupported_http_encoding");
  if (
    p.headers &&
    Object.entries(p.headers).some(
      ([key, value]) =>
        /^content-encoding$/i.test(key) && !/^identity$/i.test(value),
    )
  )
    throw new HttpError(400, "unsupported_http_encoding");
  const method = (p.method || "GET").toUpperCase();
  if (
    !["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"].includes(
      method,
    ) ||
    (["GET", "HEAD"].includes(method) && p.body !== undefined)
  )
    throw new HttpError(400, "invalid_method");
  rejectAgentPlaceholder(p.body);
  return {
    secret_alias: p.secret_alias.toUpperCase(),
    url: url.toString(),
    method,
    headers: p.headers,
    body: p.body,
    ...(p.response_mode === "git" ? { response_mode: "git" as const } : {}),
  };
}
export async function execute(
  input: unknown,
  principal: Principal,
  proof: Proof | undefined,
  requestHash: string,
  env: Env,
  _ctx: BackgroundContext,
) {
  const params = normalize(input);
  if (principal.connectorGrantId) {
    const authorized = await authority<
      | { approvalId: string }
      | { result: Awaited<ReturnType<typeof sendAuthorizedProxy>> }
    >(env, principal.tenant, { op: "execute", principal, params });
    if ("approvalId" in authorized)
      return {
        status: "approval_required",
        approval_url: new URL(
          CONNECTOR_REVIEW_PATH + "?id=" + authorized.approvalId,
          principal.audience,
        ).toString(),
      };
    if (!("result" in authorized)) throw new HttpError(503, "authority_error");
    return authorized.result;
  }
  const authorized = await authority<AuthorizedProxy>(env, principal.tenant, {
    op: "execute",
    principal,
    proof,
    requestHash,
    alias: params.secret_alias,
    url: params.url,
    method: params.method,
  });
  return sendAuthorizedProxy(params, authorized, principal, env);
}

export async function executeCapability(
  input: unknown,
  capability: string,
  env: Env,
  _ctx: BackgroundContext,
) {
  const params = normalize(input);
  const match = /^aspc1\.([A-Za-z0-9_-]{1,80})\.[A-Za-z0-9_-]{32,128}$/.exec(
    capability,
  );
  if (!match) throw new HttpError(401, "invalid_proxy_capability");
  const authorized = await authority<
    AuthorizedProxy & { principal: Principal }
  >(env, match[1], {
    op: "execute_proxy_capability",
    capabilityHash: await hash(capability),
    requestDigest: await hash(JSON.stringify(params)),
  });
  return sendAuthorizedProxy(params, authorized, authorized.principal, env);
}

async function persistAudit(env: Env, principal: Principal, event: unknown) {
  try {
    const recorded = await authority<boolean>(env, principal.tenant, {
      op: "record_audit",
      id: random(12),
      event,
    });
    if (recorded !== true) throw new Error();
  } catch {
    throw new HttpError(503, "audit_unavailable");
  }
}

function rejectAgentPlaceholder(body: unknown) {
  if (
    body !== undefined &&
    JSON.stringify(body).includes(SECRET_BODY_PLACEHOLDER)
  )
    throw new HttpError(400, "agent_placeholder_forbidden");
}

function prepareBody(params: ProxyRequestParams, policy: BrokerPolicy) {
  const { body } = params;
  rejectAgentPlaceholder(body);
  if (policy.injectionType !== "body_placeholder")
    return typeof body === "string" ? body : JSON.stringify(body);
  if (
    !isRecord(body) ||
    typeof body.template !== "string" ||
    !Object.hasOwn(policy.body_templates!, body.template) ||
    !isRecord(body.slots) ||
    Object.keys(body).some((key) => key !== "template" && key !== "slots")
  )
    throw new HttpError(400, "body_template_required");
  return renderTemplate(policy.body_templates![body.template], body.slots);
}

function denyCredentialEndpoint(url: URL) {
  let path: string;
  try {
    path = decodeURIComponent(url.pathname);
  } catch {
    throw new HttpError(403, "unsafe_target");
  }
  // Include RPC-style actions and OAuth grants as well as REST paths.
  const routes = [path];
  for (const [key, value] of url.searchParams) {
    if (/^(action|operation|method)$/i.test(key)) routes.push(value);
    if (/^grant_type$/i.test(key))
      throw new HttpError(403, "credential_endpoint_forbidden");
  }
  if (
    routes.some((route) =>
      /token|exchange|session|credential|secret|apikey|accesskey|assumerole|login|signin|authorize|authrefresh/.test(
        route.toLowerCase().replace(/[^a-z0-9]/g, ""),
      ),
    )
  )
    throw new HttpError(403, "credential_endpoint_forbidden");
}

export async function sendAuthorizedProxy(
  params: ProxyRequestParams,
  authorized: AuthorizedProxy,
  principal: Principal,
  env: Env,
  auditOutcome?: (event: unknown) => void,
  beforeSend?: () => void,
) {
  if (
    authorized.policy.injectionType === "header" &&
    BROKER_CONTROLLED_ENCODING_HEADERS.test(authorized.policy.headerName || "")
  )
    throw new HttpError(409, "unsupported_credential_header");
  const { policy } = authorized;
  const method = params.method || "GET";
  validateBrokerRules(policy);
  if (!validateRequestPolicy(policy, params.url, method).isValid)
    throw new HttpError(403, "policy_denied");
  if (params.response_mode === "git")
    throw new HttpError(403, "unsupported_response_mode");
  const url = new URL(params.url);
  denyCredentialEndpoint(url);
  let outboundBody = prepareBody(params, policy);
  const headers = new Headers();
  for (const [key, value] of Object.entries(params.headers || {})) {
    if (
      /^(authorization|proxy-authorization|cookie|host|connection|content-length|transfer-encoding|forwarded|x-forwarded-.*|cf-.*|sec-.*|x-api-key|api-key)$/i.test(
        key,
      ) ||
      UNSUPPORTED_TRANSPORT_HEADERS.test(key)
    )
      throw new HttpError(400, "reserved_header");
    headers.set(key, value);
  }
  headers.set("Accept-Encoding", "identity");
  if (
    policy.injectionType === "body_placeholder" ||
    (params.body !== undefined &&
      typeof params.body !== "string" &&
      !headers.has("Content-Type"))
  )
    headers.set("Content-Type", "application/json");

  const intent = {
    event: "proxy_intent",
    at: new Date().toISOString(),
    alias: params.secret_alias,
    method,
    host: url.host,
  };
  // Without an intent receipt from the authorization transaction, persist
  // the intent before contacting the vault.
  if (authorized.intentRecorded !== true)
    await persistAudit(env, principal, intent);
  const secret = await resolveSecret(
    principal.tenant,
    authorized.policy,
    authorized.vault,
    env,
    authorized.connection || undefined,
  );
  if (!secret || secret.length > 8192 || /[\r\n]/.test(secret))
    throw new HttpError(502, "invalid_credential_value");
  const redactionTargets = [secret];
  try {
    switch (authorized.policy.injectionType) {
      case "bearer":
        headers.set("Authorization", "Bearer " + secret);
        break;
      case "header":
        headers.set(authorized.policy.headerName!, secret);
        break;
      case "basic": {
        const payload = btoa(
          String.fromCharCode(
            ...new TextEncoder().encode(
              (authorized.policy.username || "") + ":" + secret,
            ),
          ),
        );
        const credential = "Basic " + payload;
        redactionTargets.push(credential, payload);
        headers.set("Authorization", credential);
        break;
      }
      case "query_param": {
        const name = authorized.policy.queryParamName!;
        url.searchParams.set(name, secret);
        // Capture the actual form encoding sent upstream, including space-to-plus
        // conversion and punctuation escaping, rather than encodeURIComponent.
        const field = url.searchParams
          .toString()
          .split("&")
          .find((part) => part.startsWith(name + "="))!;
        redactionTargets.push(field.slice(name.length + 1));
        break;
      }
      case "body_placeholder":
        outboundBody = outboundBody!.replace(
          JSON.stringify(SECRET_BODY_PLACEHOLDER),
          () => JSON.stringify(secret),
        );
        break;
    }
  } catch {
    throw new HttpError(502, "invalid_credential_value");
  }
  let response: Response;
  try {
    response = await pinnedFetch(
      url.toString(),
      {
        method,
        headers,
        body: outboundBody,
        redirect: "manual",
        signal: AbortSignal.timeout(10_000),
      },
      { beforeSend },
    );
  } catch (error) {
    if (beforeSend && error instanceof HttpError) throw error;
    throw new HttpError(502, "upstream_unavailable");
  }
  const outcome = {
    event: "proxy_outcome",
    at: new Date().toISOString(),
    alias: params.secret_alias,
    method,
    host: url.host,
    status: response.status,
  };
  try {
    if (auditOutcome) auditOutcome(outcome);
    else await persistAudit(env, principal, outcome);
  } catch (error) {
    await response.body?.cancel().catch(() => {});
    throw error;
  }
  const type = response.headers.get("content-type") || "";
  const mediaType = type.split(";", 1)[0].trim().toLowerCase();
  const charsetFields = type
    .split(";")
    .slice(1)
    .filter((parameter) => /^\s*charset(?:\s*=|\s*$)/i.test(parameter));
  const charsetMatch =
    charsetFields.length === 1
      ? /^\s*charset\s*=\s*(?:"([^"]+)"|([^";\s]+))\s*$/i.exec(charsetFields[0])
      : null;
  const charset = charsetMatch?.[1] || charsetMatch?.[2];
  const redirect = response.status >= 300 && response.status < 400;
  const bodyless =
    !response.body &&
    (method === "HEAD" || [204, 205, 304].includes(response.status));
  const statusOnly =
    redirect ||
    bodyless ||
    !policy.response_fields ||
    policy.response_fields === "status_only";
  const jsonType =
    mediaType === "application/json" ||
    /^application\/[a-z0-9!#$&^_.+-]+\+json$/.test(mediaType);
  if (
    (response.headers.has("content-encoding") &&
      !/^identity$/i.test(response.headers.get("content-encoding") || "")) ||
    (!statusOnly && !jsonType) ||
    (charsetFields.length > 0 && (!charset || !/^utf-?8$/i.test(charset)))
  ) {
    await response.body?.cancel();
    throw new HttpError(502, "unsupported_response_type");
  }
  let raw: string;
  try {
    raw = await readText(response, 512 * 1024, true);
  } catch (error) {
    if (error instanceof HttpError) throw error;
    throw new HttpError(502, "unsupported_response_encoding");
  }
  let data: unknown;
  let redactionsCount = 0;
  try {
    if (!statusOnly && policy.response_fields === "full_json")
      ({ data, redactionsCount } = fullJsonResponse(
        raw,
        response.headers,
        redactionTargets,
      ));
    else
      data = allowResponseFields(
        raw,
        response.headers,
        redactionTargets,
        statusOnly ? "status_only" : (policy.response_fields as string[]),
      );
  } catch {
    throw new HttpError(502, "unsafe_upstream_response");
  }
  return {
    status: response.status,
    ...(redirect ? { redirectBlocked: true } : {}),
    headers: {},
    data,
    redactionsCount,
  };
}
