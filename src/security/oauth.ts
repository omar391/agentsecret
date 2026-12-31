import type {
  Env,
  Grant,
  Principal,
  SecretPolicy,
  Session,
  VaultConnection,
} from "../types";
import { authority } from "../state/authority-kernel";
import { control, sameOrigin } from "./auth";
import { requireCustomerSession } from "../auth/sessions";
import { findAccountById } from "../registry/store";
import { verifyProof } from "../../protocol/dpop";
import {
  CONNECTOR_ACCESS_PREFIX,
  CONNECTOR_REFRESH_PREFIX,
  CONNECTOR_REVIEW_PATH,
  CONNECTOR_SCOPES,
  CONNECTOR_SIGN_IN_QUERY,
  connectorAuthorizationPath,
  oauthClient,
  type ConnectorApproval,
} from "./connector";
import {
  DEVICE_CLIENT_ID,
  DEVICE_GRANT_IDLE_TTL,
  DEVICE_REFRESH_PREFIX,
} from "./device-grants";
import {
  CONFIGURE_SCOPE,
  parseConfigureForm,
  RELEASE_SCOPE,
} from "./configure";
import {
  externalClientName,
  externalRedirectMatches,
  isAllowedCimdId,
  isDynamicClientId,
  resolveExternalClient,
  type ExternalClientBinding,
  type ExternalClientKind,
} from "./oauth-clients";
import {
  body,
  escape,
  hash,
  html,
  HttpError,
  json,
  now,
  random,
  reference,
  referenceTenant,
  tenantId,
} from "./primitives";

function credentialSink(policy: SecretPolicy, connector = false): string {
  if (connector && policy.injectionType === "bearer")
    return "Authorization header (Bearer)";
  if (connector && policy.injectionType === "basic")
    return "Authorization header (Basic)";
  if (policy.injectionType === "header")
    return `header ${policy.headerName || ""}`;
  if (policy.injectionType === "query_param")
    return `query parameter ${policy.queryParamName || ""}`;
  if (policy.injectionType === "body_placeholder")
    return "one {{AGENTSECRET_SECRET}} request-body placeholder";
  return policy.injectionType;
}

/**
 * The explicit, default-off configure grant on a CLI approval page. The owner ticks it and sets
 * the exact destination hosts and the existing vault items the login may bind in the same form.
 */
function configureFieldset(
  connections: Array<{ id: string; alias: string; provider: string }> = [],
): string {
  const list = connections.length
    ? connections
        .map(
          (connection) =>
            `${escape(connection.alias)} (${escape(connection.provider)}, id ${escape(connection.id)})`,
        )
        .join("; ")
    : "none";
  return `<fieldset><legend>Configure from this CLI (off unless ticked)</legend><p>Lets this CLI login create new aliases and link new vaults while the login lasts. It can never edit, widen or delete an existing alias, vault link, policy or trust rule. A created alias can send its credential only to the exact hosts listed here, with GET and HEAD only unless the host is also listed for writes. Revoking this login ends these rights at once; aliases it created stay and are marked in the dashboard.</p><label><input type="checkbox" name="configure" value="on"> Allow this login to create aliases and vault links</label><label>Destination hosts (exact hostnames, comma separated) <input name="configure_hosts" value="" autocomplete="off"></label><label>Hosts that may also receive write methods (subset of the above) <input name="configure_write_hosts" value="" autocomplete="off"></label><label>Existing vault items it may bind (one per line: vault-connection item-reference; empty means new values only) <textarea name="configure_items" rows="3"></textarea></label><p>Vault connections: ${list}</p></fieldset>`;
}

/** Default-off right to receive keys, on a CLI approval page. Names exactly what it covers. */
function releaseFieldset(policies: SecretPolicy[]): string {
  const aliases = policies
    .filter((policy) => policy.agentRelease)
    .map((policy) => policy.alias);
  if (!aliases.length)
    return `<p>This login also asked to receive keys. No alias listed here allows that, so it will only be able to send requests.</p>`;
  return `<fieldset><legend>Hand over keys to this CLI (off unless ticked)</legend><p>Lets this login receive the key itself for ${escape(aliases.join(", "))}, if approved above, in a private file or a program's environment. The agent and every program in its container can then read, copy and send the key anywhere. The destination, method and path limits no longer hold it back, and revoking this login does not take the key back: only changing the key at its provider does.</p><label><input type="checkbox" name="release" value="on"> Allow this login to receive these keys</label></fieldset>`;
}
const releaseTicked = (input: Record<string, unknown>) =>
  input.release === "on" || input.release === "true" || input.release === true;

/** What an alias lets an agent see beyond the default, for the consent pages. */
function agentAccess(policy: SecretPolicy & { response_fields?: unknown }) {
  return (
    (policy.response_fields === "full_json"
      ? "; replies: the full JSON reply"
      : "") +
    (policy.agentRelease ? "; key: can be handed over after approval" : "")
  );
}

function validateResource(value: unknown, origin: string): string | undefined {
  if (value === undefined || value === origin || value === origin + "/mcp")
    return value;
  throw new HttpError(400, "invalid_target");
}

function connectorSignIn(env: Env, url: URL) {
  const continuation = connectorAuthorizationPath(url.pathname + url.search);
  if (!continuation) throw new HttpError(400, "invalid_authorization_request");
  const query =
    CONNECTOR_SIGN_IN_QUERY + continuation.slice(continuation.indexOf("?") + 1);
  const providers = [];
  if (env.GITHUB_OAUTH_CLIENT_ID && env.GITHUB_OAUTH_CLIENT_SECRET)
    providers.push(["github", "GitHub"]);
  if (env.GOOGLE_OIDC_CLIENT_ID && env.GOOGLE_OIDC_CLIENT_SECRET)
    providers.push(["google", "Google"]);
  const links = providers.map(
    ([id, label]) =>
      `<p><a class="button" href="/auth/${id}${escape(query)}">Sign in with ${label}</a></p>`,
  );
  return html(
    "<h1>Sign in to authorize this connector</h1>" +
      (links.join("") || "<p>Sign-in is unavailable.</p>"),
  );
}

export function validateClient(env: Env, clientId: string, redirect: string) {
  let url: URL;
  try {
    url = new URL(redirect);
  } catch {
    throw new HttpError(400, "invalid_redirect_uri");
  }
  if (url.username || url.password || url.hash)
    throw new HttpError(400, "invalid_redirect_uri");
  if (
    clientId === "agentsecret-cli" &&
    url.protocol === "http:" &&
    url.hostname === "127.0.0.1" &&
    url.pathname === "/callback" &&
    !url.search &&
    !!url.port
  )
    return;
  const client = oauthClient(env, clientId);
  if (url.protocol !== "https:" || !client?.redirectUris.includes(redirect))
    throw new HttpError(400, "invalid_redirect_uri");
  return client;
}
export async function authorize(
  request: Request,
  env: Env,
  url: URL,
): Promise<Response> {
  const clientId = url.searchParams.get("client_id") || "";
  const redirectUri = url.searchParams.get("redirect_uri") || "";
  const challenge = url.searchParams.get("code_challenge") || "";
  const state = url.searchParams.get("state");
  if (
    url.searchParams.get("response_type") !== "code" ||
    url.searchParams.get("code_challenge_method") !== "S256" ||
    !/^[\w-]{43}$/.test(challenge) ||
    (state !== null && (!state || state.length > 512))
  )
    throw new HttpError(400, "invalid_authorization_request");
  let externalKind: ExternalClientKind | undefined;
  if (clientId !== "agentsecret-cli" && !oauthClient(env, clientId)) {
    if (isDynamicClientId(clientId)) externalKind = "dynamic";
    else if (isAllowedCimdId(env, clientId)) externalKind = "cimd";
  }
  const client = externalKind
    ? undefined
    : validateClient(env, clientId, redirectUri);
  if (request.method !== "GET" && request.method !== "POST")
    throw new HttpError(405, "method_not_allowed");
  const origin = env.PUBLIC_ORIGIN || url.origin;
  const resources = url.searchParams.getAll("resource");
  if (resources.length > 1) throw new HttpError(400, "invalid_target");
  const resource = validateResource(resources[0], origin);
  const connector = resource === origin + "/mcp";
  const connectorClient =
    externalKind || (client?.connector && clientId !== "agentsecret-cli");
  if ((connector && !connectorClient) || (externalKind && !connector))
    throw new HttpError(400, "invalid_target");
  if (!connector && !state)
    throw new HttpError(400, "invalid_authorization_request");
  const audience = connector ? origin + "/mcp" : origin;
  let principal: Principal;
  try {
    principal = await control(request, env);
  } catch (error) {
    // A browser that reaches the consent page without a session is sent to customer sign-in;
    // there is no shared-password browser fallback. The workload credential remains available
    // through its Authorization: Bearer path until workload federation lands.
    if (
      connector &&
      request.method === "GET" &&
      !request.headers.has("Authorization") &&
      error instanceof HttpError &&
      error.status === 401
    )
      return connectorSignIn(env, url);
    if (request.method === "GET" && !connector)
      return new Response(null, {
        status: 303,
        headers: { Location: "/?view=dashboard", "Cache-Control": "no-store" },
      });
    // Do not turn a body field into a workload credential. That would make the shared
    // MCP_AUTH_TOKEN a browser password again. Agent clients authenticate with Bearer directly.
    throw new HttpError(401, "unauthorized");
  }
  requireCustomerSession(principal);
  let externalClient: ExternalClientBinding | undefined;
  let externalScopes: string[] | undefined;
  if (externalKind) {
    const metadata = await resolveExternalClient(
      env,
      clientId,
      externalKind,
      principal.tenant,
    );
    if (!metadata || !externalRedirectMatches(metadata, redirectUri))
      throw new HttpError(400, "invalid_redirect_uri");
    externalClient = {
      kind: externalKind,
      name: externalClientName(metadata, clientId),
    };
    externalScopes = metadata.scopes;
  }
  const scope = url.searchParams.get("scope");
  const requestedScope = externalScopes
    ? (scope ?? externalScopes.join(" "))
    : scope || "secrets:proxy secrets:read";
  const requestDigest = await hash(
    JSON.stringify([
      url.searchParams.get("response_type"),
      clientId,
      redirectUri,
      challenge,
      url.searchParams.get("code_challenge_method"),
      state,
      requestedScope,
      url.searchParams.get("aliases") || "",
      ...(connector ? [audience] : []),
      ...(externalClient ? [externalClient] : []),
    ]),
  );
  const requested = requestedScope.split(" ").filter(Boolean);
  if (
    !requested.length ||
    requested.some(
      (scope) =>
        !(
          externalScopes ?? [
            "secrets:proxy",
            "secrets:read",
            "secrets:write",
            // Only the AgentSecret CLI may ask; the owner still has to tick it.
            ...(clientId === DEVICE_CLIENT_ID && !connector
              ? [CONFIGURE_SCOPE, RELEASE_SCOPE]
              : []),
          ]
        ).includes(scope),
    )
  )
    throw new HttpError(400, "invalid_scope");
  const permitted = requested.filter(
    (scope) =>
      principal.scopes.includes(scope) || principal.scopes.includes("admin"),
  );
  if (!permitted.length) throw new HttpError(403, "insufficient_scope");
  if (
    !connector &&
    requested.includes("secrets:write") &&
    !permitted.includes("secrets:write")
  )
    throw new HttpError(403, "insufficient_scope");
  const scopes = connector
    ? [...new Set(permitted)].filter((scope) =>
        CONNECTOR_SCOPES.includes(scope),
      )
    : permitted;
  if (!scopes.length) throw new HttpError(400, "invalid_scope");
  const submitted =
    request.method === "POST"
      ? await body(request.clone() as unknown as Request)
      : {};
  const parseAliases = (value: unknown) =>
    String(value || "")
      .split(",")
      .map((alias) => alias.trim().toUpperCase())
      .filter(Boolean);
  const clientRequestedAliases = parseAliases(url.searchParams.get("aliases"));
  const requestedAliases = parseAliases(
    submitted.aliases ?? url.searchParams.get("aliases"),
  );
  if (
    requestedAliases.length > 30 ||
    clientRequestedAliases.length > 30 ||
    [...requestedAliases, ...clientRequestedAliases].some(
      (alias) => !/^[A-Z][A-Z0-9_]{0,63}$/.test(alias),
    ) ||
    (clientRequestedAliases.length > 0 &&
      requestedAliases.some((alias) => !clientRequestedAliases.includes(alias)))
  )
    throw new HttpError(400, "invalid_alias_grant");
  const aliases = [...new Set(requestedAliases)].filter(
    (alias) =>
      principal.aliases === undefined || principal.aliases.includes(alias),
  );
  if (aliases.length !== new Set(requestedAliases).size)
    throw new HttpError(400, "invalid_alias_grant");
  const code = reference("ac2", principal.tenant);
  if (request.method === "GET") {
    const consentId = random(24);
    const [reviewed, account] = await Promise.all([
      authority<{
        aliases: string[];
        policies: SecretPolicy[];
        connections: VaultConnection[];
        vaultConnections?: Array<{
          id: string;
          alias: string;
          provider: string;
        }>;
      }>(env, principal.tenant, {
        op: "create_consent",
        principal,
        key: consentId,
        ...(clientRequestedAliases.length
          ? { aliases: clientRequestedAliases }
          : {}),
        clientId,
        ...(externalClient && { externalClient }),
        scopes,
        requestDigest,
        connector,
      }),
      env.DB
        ? findAccountById(env.DB, principal.tenant)
        : Promise.resolve(null),
    ]);
    const showing = reviewed.policies;
    const connections = reviewed.connections;
    const connectionLabel = (id?: string) => {
      const connection = connections.find((item) => item.id === id);
      return connection
        ? `${connection.alias} (${connection.provider})`
        : "legacy default vault";
    };
    const policyRows = showing.length
      ? showing
          .map(
            (policy) =>
              `<li><strong>${escape(policy.alias)}</strong> — ${escape(policy.description)}; destination: ${escape(policy.allowedDomains.join(", "))}; methods: ${escape(policy.allowedMethods.join(", "))}; credential sink: ${escape(credentialSink(policy, connector))}; connection: ${escape(connectionLabel(policy.connectionId))}${agentAccess(policy)}${scopes.includes("secrets:write") ? `; owner write grant: create ${policy.secretWrite?.create ? "yes" : "no"}, update ${policy.secretWrite?.update ? "yes" : "no"}, delete ${policy.secretWrite?.delete ? "yes" : "no"}` : ""}</li>`,
          )
          .join("")
      : "<li>No currently configured aliases</li>";
    const initialAliases =
      url.searchParams.get("aliases") || showing.map((p) => p.alias).join(",");
    const reviewTerms =
      "Review each alias, destination, method, credential sink, and vault connection.";
    // Mirrors the authority's redeem: only a CLI login approved from a customer browser session
    // becomes a rolling family; a bootstrap approval stays a one-hour session.
    const rolling =
      clientId === DEVICE_CLIENT_ID &&
      !principal.bootstrap &&
      principal.purpose === "control";
    const terms = connector
      ? `</p><p>Bearer connector access lasts up to 30 days. It can list selected aliases and send requests within their policies after first-use approval. You can revoke it in the dashboard or through the connector grants API.</p><p>${reviewTerms}`
      : rolling
        ? ` ${ROLLING_LOGIN_TERMS}</p><p>${reviewTerms} Secret write is limited to the separately approved create, update, and delete actions shown for each alias.`
        : ` Expires within one hour and no later than this sign-in session.</p><p>${reviewTerms} Secret write is limited to the separately approved create, update, and delete actions shown for each alias.`;
    const clientName = externalClient?.name || client?.name || clientId;
    const verification = externalClient ? "<p>Unverified client</p>" : "";
    return html(
      `<h1>Authorize ${escape(Array.from(clientName).slice(0, 120).join(""))}</h1><p>Redirect host: ${escape(new URL(redirectUri).host)}</p>${verification}<p>Account: ${escape(account?.name || principal.tenant)}</p><p>Operation profile: HTTP secret proxy. Scopes: ${escape(scopes.join(", "))}.${terms} Editing a policy later requires fresh agent consent.</p><ul>${policyRows}</ul><form method="post" action="${escape(url.pathname + url.search)}"><input type="hidden" name="consent_id" value="${escape(consentId)}"><label>Approved aliases (comma separated) <input name="aliases" value="${escape(initialAliases)}" autocomplete="off"></label>${scopes.includes(CONFIGURE_SCOPE) ? configureFieldset(reviewed.vaultConnections) : ""}${scopes.includes(RELEASE_SCOPE) && rolling ? releaseFieldset(showing) : ""}<button>Authorize client</button></form>`,
    );
  }
  sameOrigin(request, true);
  const configure = scopes.includes(CONFIGURE_SCOPE)
    ? parseConfigureForm(submitted)
    : undefined;
  const grant: Grant = {
    kind: "code",
    status: "approved",
    audience,
    exp: Math.min(now() + 300, principal.exp),
    sessionExp: Math.min(now() + 3600, principal.exp),
    clientId,
    redirectUri,
    ...(externalClient && { externalClient }),
    challenge,
    scopes,
    aliases,
    parent: principal.bootstrap ? undefined : principal.hash,
    epoch: principal.epoch,
  };
  await authority(env, principal.tenant, {
    op: "put_grant",
    principal,
    hash: await hash(code),
    grant,
    consentKey: String(submitted.consent_id || ""),
    requestDigest,
    connector,
    ...(configure && { configure }),
    ...(scopes.includes(RELEASE_SCOPE) &&
      releaseTicked(submitted) && { release: true }),
  });
  const target = new URL(redirectUri);
  target.searchParams.set("code", code);
  if (state !== null) target.searchParams.set("state", state);
  if (connector) {
    const callback = target.toString();
    const response = html(
      `<h1>Connector authorized</h1><p><a class="button" href="${escape(callback)}">Return to connector</a></p>`,
    );
    // Start a separate navigation from this document, outside the form submission.
    response.headers.set("Refresh", "0; url=" + callback);
    response.headers.set("Referrer-Policy", "no-referrer");
    return response;
  }
  return new Response(null, {
    status: 302,
    headers: {
      Location: target.toString(),
      "Cache-Control": "no-store",
      "Referrer-Policy": "no-referrer",
    },
  });
}
export async function token(request: Request, env: Env): Promise<Response> {
  const input = await body(request, "resource");
  const origin = env.PUBLIC_ORIGIN || new URL(request.url).origin;
  const type = input.grant_type;
  const usesClientAuthentication =
    request.headers.has("Authorization") ||
    ["client_secret", "client_assertion", "client_assertion_type"].some(
      (field) => Object.hasOwn(input, field),
    );
  if (
    type === "refresh_token" &&
    typeof input.refresh_token === "string" &&
    input.refresh_token.startsWith(DEVICE_REFRESH_PREFIX + ".")
  )
    return deviceRefresh(request, env, input, origin, usesClientAuthentication);
  if (type === "refresh_token") {
    const resource = validateResource(input.resource, origin);
    if (request.headers.has("DPoP"))
      throw new HttpError(400, "invalid_dpop_proof");
    if (resource !== undefined && resource !== origin + "/mcp")
      throw new HttpError(400, "invalid_target");
    let tenant: string;
    try {
      tenant = referenceTenant(input.refresh_token, CONNECTOR_REFRESH_PREFIX);
    } catch {
      throw new HttpError(400, "invalid_grant");
    }
    try {
      return await connectorTokens(env, tenant, {
        op: "rotate_connector_refresh",
        refreshHash: await hash(input.refresh_token as string),
        clientId: input.client_id,
        audience: origin + "/mcp",
        scope: input.scope,
        usesClientAuthentication,
      });
    } catch (error) {
      if (error instanceof HttpError && [401, 403, 410].includes(error.status))
        throw new HttpError(400, "invalid_grant");
      throw error;
    }
  }
  if (
    type !== "authorization_code" &&
    type !== "urn:ietf:params:oauth:grant-type:device_code"
  )
    throw new HttpError(400, "unsupported_grant_type");
  const raw = String(
    type === "authorization_code" ? input.code || "" : input.device_code || "",
  );
  const tenant = referenceTenant(
    raw,
    type === "authorization_code" ? "ac2" : "dc2",
  );
  const digest = await hash(raw);
  const grant = await authority<Grant | null>(env, tenant, {
    op: "peek_grant",
    hash: digest,
  });
  if (!grant || grant.exp <= now()) throw new HttpError(400, "invalid_grant");
  if (grant.externalClient && usesClientAuthentication)
    throw new HttpError(400, "invalid_client");
  const connector =
    type === "authorization_code" &&
    grant.kind === "code" &&
    grant.connectorPolicyRevisions !== undefined;
  if (grant.audience !== (connector ? origin + "/mcp" : origin))
    throw new HttpError(400, "invalid_grant");
  if (
    type === "authorization_code" &&
    input.resource !== undefined &&
    input.resource !== grant.audience
  )
    throw new HttpError(400, "invalid_target");
  if (connector && request.headers.has("DPoP"))
    throw new HttpError(400, "invalid_dpop_proof");
  const proof = connector ? undefined : await verifyProof(request);
  if (grant.jkt && grant.jkt !== proof?.jkt)
    throw new HttpError(400, "invalid_dpop_proof");
  if (type === "authorization_code") {
    const verifier = input.code_verifier;
    if (
      grant.kind !== "code" ||
      typeof verifier !== "string" ||
      !/^[A-Za-z0-9._~-]{43,128}$/.test(verifier) ||
      input.client_id !== grant.clientId ||
      input.redirect_uri !== grant.redirectUri ||
      (await hash(verifier)) !== grant.challenge
    )
      throw new HttpError(400, "invalid_grant");
    if (connector) {
      if (input.scope !== undefined) {
        if (typeof input.scope !== "string")
          throw new HttpError(400, "invalid_scope");
        const scopes = new Set(input.scope.trim().split(/ +/));
        if (
          scopes.size !== grant.scopes.length ||
          grant.scopes.some((scope) => !scopes.has(scope))
        )
          throw new HttpError(400, "invalid_scope");
      }
      return connectorTokens(env, tenant, {
        op: "redeem",
        hash: digest,
        expected: JSON.stringify(grant),
        connector: true,
        grantId: random(32),
        audience: origin + "/mcp",
      });
    }
  } else {
    if (grant.kind !== "device" || input.client_id !== grant.clientId)
      throw new HttpError(400, "invalid_grant");
    if (grant.status === "pending") {
      const error = await authority<string>(env, tenant, {
        op: "poll",
        hash: digest,
        proof,
      });
      return json({ error }, 400);
    }
  }
  if (!proof) throw new HttpError(400, "invalid_dpop_proof");
  const accessToken = reference("as2", tenant);
  // A customer-approved CLI login becomes a rolling, DPoP-bound refresh family.
  const refreshToken =
    grant.clientId === DEVICE_CLIENT_ID
      ? reference(DEVICE_REFRESH_PREFIX, tenant)
      : undefined;
  const session: Session = {
    tenant,
    purpose: "agent",
    audience: grant.audience,
    scopes: grant.scopes,
    aliases: grant.aliases,
    jkt: proof.jkt,
    exp: Math.min(now() + 3600, grant.sessionExp || grant.exp),
    epoch: grant.epoch,
  };
  const issued = await authority<Session>(env, tenant, {
    op: "redeem",
    hash: digest,
    expected: JSON.stringify(grant),
    proof,
    tokenHash: await hash(accessToken),
    session,
    ...(refreshToken && {
      grantId: random(32),
      nextRefreshHash: await hash(refreshToken),
    }),
  });
  return json({
    access_token: accessToken,
    token_type: "DPoP",
    expires_in: issued.exp - now(),
    ...(refreshToken &&
      issued.deviceGrantId && { refresh_token: refreshToken }),
    scope: issued.scopes.join(" "),
    assigned_aliases: issued.aliases,
  });
}

/** Consent wording for a rolling CLI login (browser loopback and device code). */
const ROLLING_LOGIN_TERMS = `Access tokens last up to one hour and renew while the CLI is in use; the login ends after ${DEVICE_GRANT_IDLE_TTL / 86400} idle days, when you log out, or when you revoke it in the dashboard. First-use approvals you give for this CLI login last for this CLI login.`;

async function deviceRefresh(
  request: Request,
  env: Env,
  input: Record<string, unknown>,
  origin: string,
  usesClientAuthentication: boolean,
): Promise<Response> {
  // The CLI is a public client: its refresh token is bound to the DPoP key that redeemed the
  // login, never to a client secret.
  if (usesClientAuthentication) throw new HttpError(400, "invalid_client");
  if (input.client_id !== DEVICE_CLIENT_ID)
    throw new HttpError(400, "invalid_grant");
  if (input.resource !== undefined && input.resource !== origin)
    throw new HttpError(400, "invalid_target");
  if (input.scope !== undefined) throw new HttpError(400, "invalid_scope");
  let tenant: string;
  try {
    tenant = referenceTenant(input.refresh_token, DEVICE_REFRESH_PREFIX);
  } catch {
    throw new HttpError(400, "invalid_grant");
  }
  const proof = await verifyProof(request);
  const accessToken = reference("as2", tenant);
  const refreshToken = reference(DEVICE_REFRESH_PREFIX, tenant);
  let issued: Session | null;
  try {
    issued = await authority<Session | null>(env, tenant, {
      op: "rotate_device_refresh",
      refreshHash: await hash(input.refresh_token as string),
      clientId: input.client_id,
      audience: origin,
      proof,
      tokenHash: await hash(accessToken),
      nextRefreshHash: await hash(refreshToken),
    });
  } catch (error) {
    // Only the authority's own verdict on the login ends it on the client. Anything else
    // (a suspended account, an expired or replayed proof, an unavailable service) is passed
    // through so the CLI keeps its local session and reports the error.
    if (
      error instanceof HttpError &&
      (error.code === "invalid_grant" || error.code === "invalid_token")
    )
      throw new HttpError(400, "invalid_grant");
    if (
      error instanceof HttpError &&
      (error.code === "invalid_dpop_proof" || error.code === "replayed_proof")
    )
      throw new HttpError(400, "invalid_dpop_proof");
    throw error;
  }
  if (!issued) throw new HttpError(400, "invalid_grant");
  return json({
    access_token: accessToken,
    token_type: "DPoP",
    expires_in: Math.max(0, issued.exp - now()),
    refresh_token: refreshToken,
    scope: issued.scopes.join(" "),
    assigned_aliases: issued.aliases,
  });
}

export async function revokeDeviceRefreshToken(
  env: Env,
  origin: string,
  input: Record<string, unknown>,
): Promise<void> {
  try {
    const tenant = referenceTenant(input.token, DEVICE_REFRESH_PREFIX);
    await authority(env, tenant, {
      op: "revoke_device_refresh",
      refreshHash: await hash(input.token as string),
      clientId: input.client_id,
      audience: origin,
      tenant,
    });
  } catch (error) {
    if (
      !(error instanceof HttpError) ||
      ![401, 403, 410].includes(error.status)
    )
      throw error;
  }
}

async function connectorTokens(
  env: Env,
  tenant: string,
  command: { op: string; [key: string]: unknown },
): Promise<Response> {
  const accessToken = reference(CONNECTOR_ACCESS_PREFIX, tenant);
  const refreshToken = reference(CONNECTOR_REFRESH_PREFIX, tenant);
  const issued = await authority<Session | null>(env, tenant, {
    ...command,
    tokenHash: await hash(accessToken),
    nextRefreshHash: await hash(refreshToken),
  });
  if (!issued) throw new HttpError(400, "invalid_grant");
  return json({
    access_token: accessToken,
    token_type: "Bearer",
    expires_in: Math.max(0, issued.exp - now()),
    refresh_token: refreshToken,
    scope: issued.scopes.join(" "),
    assigned_aliases: issued.aliases,
  });
}

export async function revokeConnectorToken(
  env: Env,
  origin: string,
  input: Record<string, unknown>,
): Promise<Response> {
  const { token, client_id: clientId } = input;
  if (
    typeof token !== "string" ||
    !token ||
    typeof clientId !== "string" ||
    !clientId ||
    Object.hasOwn(input, "grantId")
  )
    throw new HttpError(400, "invalid_request");
  if (token.startsWith(CONNECTOR_ACCESS_PREFIX + "."))
    throw new HttpError(400, "unsupported_token_type");
  if (token.startsWith(DEVICE_REFRESH_PREFIX + ".")) {
    await revokeDeviceRefreshToken(env, origin, input);
    return new Response(null, { headers: { "Cache-Control": "no-store" } });
  }
  try {
    const tenant = referenceTenant(token, CONNECTOR_REFRESH_PREFIX);
    await authority(env, tenant, {
      op: "revoke_connector_refresh",
      refreshHash: await hash(token),
      clientId,
      audience: origin + "/mcp",
    });
  } catch (error) {
    if (
      !(error instanceof HttpError) ||
      ![401, 403, 410].includes(error.status)
    )
      throw error;
  }
  // Revocation is idempotent and does not disclose whether the token exists.
  return new Response(null, { headers: { "Cache-Control": "no-store" } });
}

export async function connectorReview(
  request: Request,
  env: Env,
  principal: Principal,
): Promise<Response> {
  const id = new URL(request.url).searchParams.get("id");
  if (!id || !/^[\w-]{43}$/.test(id))
    throw new HttpError(404, "approval_not_found");
  if (request.method === "POST") {
    sameOrigin(request, true);
    if (request.headers.get("Sec-Fetch-Site") === "cross-site")
      throw new HttpError(403, "origin_denied");
    const input = await body(request);
    if (input.decision !== "approved" && input.decision !== "denied")
      throw new HttpError(400, "invalid_approval_decision");
    await authority(env, principal.tenant, {
      op: "decide_connector_approval",
      principal,
      id,
      decision: input.decision,
      consentKey: input.consent_id,
    });
    return html(
      input.decision === "approved"
        ? "<h1>Connector request approved</h1><p>The connector can retry its request.</p>"
        : "<h1>Connector request denied</h1>",
    );
  }
  const {
    approval,
    clientName,
    unverifiedClient,
    policy,
    consentId,
    cliLogin,
  } = await authority<{
    approval: ConnectorApproval;
    clientName: string;
    unverifiedClient?: { id: string; callbackOrigin: string };
    policy: SecretPolicy;
    consentId: string | null;
    cliLogin?: boolean;
  }>(env, principal.tenant, {
    op: "review_connector_approval",
    principal,
    id,
  });
  if (approval.kind === "release") {
    const decide =
      approval.status === "pending"
        ? `<form method="post" action="${CONNECTOR_REVIEW_PATH}?id=${id}"><input type="hidden" name="consent_id" value="${escape(consentId ?? "")}"><button name="decision" value="approved">Hand over the key</button><button name="decision" value="denied">Deny</button></form>`
        : `<p>This request was ${approval.status}.</p>`;
    return html(
      `<h1>Hand over a key to an agent?</h1><ul><li>Client <strong>${escape(clientName)}</strong></li>${unverifiedClient ? `<li>Unverified client. Client ID: ${escape(unverifiedClient.id)}. Callback origin: ${escape(unverifiedClient.callbackOrigin)}</li>` : ""}<li>Alias <strong>${escape(approval.alias)}</strong></li></ul><p>The agent gets the key itself in its own container, not only its replies. It and every program there can then read, copy and send the key anywhere. The destination, method and path limits no longer hold it back, and disconnecting the client does not take the key back: only changing the key at its provider does.</p><p>The key is not shown in the chat. Approval applies to this alias while this connection and the alias's settings stay the same, so the agent can fetch the key again in that time.</p>${decide}`,
    );
  }
  const form =
    approval.status === "pending"
      ? `<p>Approval applies to this alias for the current policy revision${cliLogin ? " and lasts for this CLI login" : ""}. Allowed destinations are ${escape(policy.allowedDomains.join(", "))}. Allowed methods are ${escape(policy.allowedMethods.join(", "))}. Path rules (! excludes): ${escape(policy.pathPatterns?.join(", ") || "all paths")}.</p><form method="post" action="${CONNECTOR_REVIEW_PATH}?id=${id}"><input type="hidden" name="consent_id" value="${escape(consentId ?? "")}"><button name="decision" value="approved">Approve</button><button name="decision" value="denied">Deny</button></form>`
      : `<p>This connector request was ${approval.status}.</p>`;
  return html(
    `<h1>Review connector request</h1><ul><li>Client <strong>${escape(clientName)}</strong></li>${unverifiedClient ? `<li>Unverified client. Client ID: ${escape(unverifiedClient.id)}. Callback origin: ${escape(unverifiedClient.callbackOrigin)}</li>` : ""}<li>Alias <strong>${escape(approval.alias)}</strong></li><li>Destination <strong>${escape(approval.origin)}</strong></li><li>Method <strong>${escape(approval.method)}</strong></li><li>Credential sink <strong>${escape(credentialSink(policy, true))}</strong></li>${(policy as { response_fields?: unknown }).response_fields === "full_json" ? "<li>Replies <strong>the agent sees the full JSON reply</strong></li>" : ""}</ul>${form}`,
  );
}
export async function deviceCode(
  request: Request,
  env: Env,
): Promise<Response> {
  const input = await body(request);
  const tenant = tenantId(input.tenant || "default");
  const proof = await verifyProof(request);
  await authority(env, tenant, {
    op: "rate",
    key:
      "device:" +
      (await hash(request.headers.get("CF-Connecting-IP") || "local")),
    limit: 10,
  });
  if (input.client_id !== "agentsecret-cli")
    throw new HttpError(400, "invalid_client");
  const requestedScopes = Array.isArray(input.scope)
    ? input.scope
    : String(input.scope || "secrets:proxy secrets:read")
        .split(" ")
        .filter(Boolean);
  if (
    !requestedScopes.length ||
    requestedScopes.some(
      (scope) =>
        ![
          "secrets:proxy",
          "secrets:read",
          "secrets:write",
          CONFIGURE_SCOPE,
          RELEASE_SCOPE,
        ].includes(scope),
    )
  )
    throw new HttpError(400, "invalid_scope");
  const code = reference("dc2", tenant);
  const userCode = random(9).toUpperCase();
  const aliases = Array.isArray(input.aliases) ? input.aliases : [];
  if (
    aliases.length > 30 ||
    aliases.some(
      (alias) =>
        typeof alias !== "string" || !/^[A-Z][A-Z0-9_]{0,63}$/.test(alias),
    )
  )
    throw new HttpError(400, "invalid_alias_grant");
  const grant: Grant = {
    kind: "device",
    status: "pending",
    audience: env.PUBLIC_ORIGIN || new URL(request.url).origin,
    exp: now() + 600,
    clientId: "agentsecret-cli",
    jkt: proof.jkt,
    userCode,
    aliases: aliases as string[],
    scopes: [],
    requestedScopes: [...new Set(requestedScopes)],
    epoch: 0,
  };
  await authority(env, tenant, {
    op: "put_grant",
    hash: await hash(code),
    grant,
    proof,
  });
  const origin = env.PUBLIC_ORIGIN || new URL(request.url).origin;
  return json({
    device_code: code,
    user_code: userCode,
    verification_uri: origin + "/device",
    verification_uri_complete:
      origin + "/device?tenant=" + tenant + "&code=" + userCode,
    expires_in: 600,
    interval: 5,
  });
}
export async function approveDevice(
  request: Request,
  env: Env,
  authenticatedPrincipal?: Principal,
): Promise<Response> {
  const principal = authenticatedPrincipal ?? (await control(request, env));
  // Only a real customer session may approve a device. `control` alone would admit the workload
  // bootstrap credential (whose tenant owns no device codes), so the customer guard is what makes
  // "approvals work for a signed-in customer and for nobody else" an enforced property.
  requireCustomerSession(principal);
  const input = await body(request);
  if (
    typeof input.user_code !== "string" ||
    !/^[A-Z0-9_-]{12}$/.test(input.user_code)
  )
    throw new HttpError(400, "invalid_user_code");
  const aliases = String(input.aliases || "")
    .split(",")
    .map((item: string) => item.trim())
    .filter(Boolean);
  if (
    aliases.length > 30 ||
    aliases.some((alias: string) => !/^[A-Z][A-Z0-9_]{0,63}$/.test(alias))
  )
    throw new HttpError(400, "invalid_alias_grant");
  const configure = parseConfigureForm(input);
  await authority(env, principal.tenant, {
    op: "approve_device",
    principal,
    userCode: input.user_code,
    aliases,
    consentKey: input.consent_id,
    ...(configure && { configure }),
    ...(releaseTicked(input) && { release: true }),
  });
  return json({ success: true });
}

export async function deviceReview(
  request: Request,
  env: Env,
  principal?: Principal,
): Promise<Response> {
  const session = principal ?? (await control(request, env));
  requireCustomerSession(session);
  const url = new URL(request.url);
  const userCode = url.searchParams.get("code") || "";
  if (!/^[A-Z0-9_-]{12}$/.test(userCode))
    throw new HttpError(400, "invalid_user_code");
  // The verification link names the account the device code was requested for. A code started
  // for another account (for example the CLI's "default" when --tenant was omitted) can never be
  // found in this one, so say so instead of answering with invalid_grant.
  const requestedTenant = url.searchParams.get("tenant");
  if (requestedTenant !== null && requestedTenant !== session.tenant) {
    const page = html(
      `<h1>Wrong account for this device code</h1><p>This code was requested for account ${escape(requestedTenant.slice(0, 80))}, not the account you are signed in to. Start the login again with <code>agentsecret login --device --tenant ${escape(session.tenant)}</code>.</p>`,
    );
    return new Response(page.body, { status: 400, headers: page.headers });
  }
  const consentId = random(24);
  const reviewed = await authority<any>(env, session.tenant, {
    op: "device_review",
    principal: session,
    userCode,
    consentKey: consentId,
  });
  const account = env.DB ? await findAccountById(env.DB, session.tenant) : null;
  const connectionLabel = (id?: string) => {
    const connection = reviewed.connections.find(
      (item: VaultConnection) => item.id === id,
    );
    return connection
      ? `${connection.alias} (${connection.provider})`
      : "legacy default vault";
  };
  const requestedScopes = reviewed.grant.requestedScopes || [
    "secrets:proxy",
    "secrets:read",
  ];
  const rows = reviewed.policies
    .map(
      (policy: SecretPolicy) =>
        `<li><strong>${escape(policy.alias)}</strong> — ${escape(policy.description)}; destinations: ${escape(policy.allowedDomains.join(", "))}; methods: ${escape(policy.allowedMethods.join(", "))}; credential sink: ${escape(credentialSink(policy))}; connection: ${escape(connectionLabel(policy.connectionId))}${agentAccess(policy)}${requestedScopes.includes("secrets:write") ? `; owner write grant: create ${policy.secretWrite?.create ? "yes" : "no"}, update ${policy.secretWrite?.update ? "yes" : "no"}, delete ${policy.secretWrite?.delete ? "yes" : "no"}` : ""}</li>`,
    )
    .join("");
  const selectableAliases = reviewed.policies
    .map((policy: SecretPolicy) => policy.alias)
    .filter((alias: string) => (reviewed.grant.aliases || []).includes(alias));
  // Mirrors the authority's redeem: a CLI login approved from a customer browser session is a
  // rolling family; anything else ends with its first access token.
  const rolling =
    reviewed.grant.clientId === DEVICE_CLIENT_ID &&
    !session.bootstrap &&
    session.purpose === "control";
  const lifetime = rolling
    ? `First access token expires ${new Date(reviewed.sessionExp * 1000).toISOString()}.`
    : `Access expires ${new Date(reviewed.sessionExp * 1000).toISOString()}.`;
  const form = `<h1>Review device access</h1><p>Account: ${escape(account?.name || session.tenant)}</p><p>Client: ${escape(reviewed.grant.clientId)}. Requested scopes: ${escape(requestedScopes.join(", "))}. ${lifetime} Approval code expires ${new Date(reviewed.grant.exp * 1000).toISOString()}.</p>${rolling ? `<p>${ROLLING_LOGIN_TERMS}</p>` : ""}<ul>${rows || "<li>No configured aliases are eligible for the requested scopes</li>"}</ul><form method="post" action="/device"><input type="hidden" name="user_code" value="${escape(userCode)}"><input type="hidden" name="consent_id" value="${escape(consentId)}"><label>Approved aliases (comma separated) <input name="aliases" value="${escape(selectableAliases.join(","))}"></label>${requestedScopes.includes(CONFIGURE_SCOPE) && rolling ? configureFieldset(reviewed.vaultConnections) : ""}${requestedScopes.includes(RELEASE_SCOPE) && rolling ? releaseFieldset(reviewed.policies) : ""}<button>Approve selected access</button></form>`;
  return html(form);
}
