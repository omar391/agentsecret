import {
  base64url,
  createRemoteJWKSet,
  customFetch,
  decodeJwt,
  jwtVerify,
  type JWTPayload,
} from "jose";
import type { Env, Session } from "../types";
import { authority } from "../state/authority-kernel";
import { verifyProof } from "../../protocol/dpop";
import {
  body,
  hash,
  HttpError,
  json,
  now,
  reference,
  tenantId,
} from "./primitives";
import { pinnedFetch } from "./pinned-fetch";

const github = "https://token.actions.githubusercontent.com";
const gitlab = "https://gitlab.com";
interface Trust extends Record<string, unknown> {
  issuer: string;
  subject?: string;
  audience: string;
  tenant: string;
  ref: string;
  projectId?: string;
  repositoryId?: string;
  repositoryOwnerId?: string;
  jobWorkflowRef?: string;
  jobWorkflowSha?: string;
  eventName?: string | string[];
  eventNames?: string[];
  runnerEnvironment?: string;
  scopes: string[];
  aliases: string[];
  maxTtlSeconds?: number;
}

type FetchKeys = (url: string, init: RequestInit) => Promise<Response>;
const fetchKeys: FetchKeys = (url, init) =>
  pinnedFetch(url, init, { honorDeadline: true });

// Isolate injected transports from production keys. Only the two fixed issuer
// endpoints below can populate a transport's cache.
const caches = new WeakMap<
  FetchKeys,
  Map<string, ReturnType<typeof createRemoteJWKSet>>
>();
function keySet(issuer: string, transport: FetchKeys) {
  let cache = caches.get(transport);
  if (!cache) {
    cache = new Map();
    caches.set(transport, cache);
  }
  const existing = cache.get(issuer);
  if (existing) return existing;
  const url = new URL(
    issuer === github ? "/.well-known/jwks" : "/oauth/discovery/keys",
    issuer,
  );
  const keys = createRemoteJWKSet(url, {
    cacheMaxAge: 300_000,
    cooldownDuration: 30_000,
    timeoutDuration: 10_000,
    async [customFetch](url, init) {
      // Share a deadline across both attempts. Never retry a token exchange.
      for (let attempt = 0; attempt < 2 && !init.signal.aborted; attempt++) {
        let response;
        try {
          response = await transport(url, init);
        } catch {
          continue;
        }
        if (response.status === 200) return response;
        await response.body?.cancel();
        if (response.status !== 429 && response.status < 500) break;
      }
      throw new HttpError(503, "workload_keys_unavailable");
    },
  });
  cache.set(issuer, keys);
  return keys;
}

function matches(rule: Trust, claims: JWTPayload, audience: string): boolean {
  if (
    !rule ||
    rule.issuer !== claims.iss ||
    rule.audience !== audience ||
    !rule.ref ||
    typeof rule.ref !== "string" ||
    rule.ref !== claims.ref ||
    (rule.subject !== undefined && rule.subject !== claims.sub)
  )
    return false;
  if (rule.issuer === gitlab) {
    if (!rule.subject || claims.ref_protected !== "true") return false;
  } else if (rule.issuer !== github) return false;

  // Accept existing camelCase configuration and literal claim names.
  // Conflicting pins must never silently take precedence over one another.
  const pins =
    rule.issuer === gitlab
      ? [["projectId", "project_id"]]
      : [
          ["repositoryOwnerId", "repository_owner_id"],
          ["repositoryId", "repository_id"],
          ["jobWorkflowRef", "job_workflow_ref"],
          ["jobWorkflowSha", "job_workflow_sha"],
        ];
  for (const [key, claim] of pins) {
    const value = claims[claim];
    if (
      typeof value !== "string" ||
      !value ||
      (rule[key] === undefined && rule[claim] === undefined) ||
      (rule[key] !== undefined && rule[key] !== value) ||
      (rule[claim] !== undefined && rule[claim] !== value)
    )
      return false;
  }
  if (rule.issuer === gitlab) return true;
  const event = claims.event_name;
  if (event !== "push" && event !== "workflow_dispatch") return false;
  return (
    claims.runner_environment === "github-hosted" &&
    [rule.runnerEnvironment, rule.runner_environment].every(
      (pin) => pin === undefined || pin === claims.runner_environment,
    ) &&
    [rule.eventName, rule.eventNames, rule.event_name].every(
      (pin) =>
        pin === undefined ||
        (Array.isArray(pin) ? pin.includes(event) : pin === event),
    )
  );
}

export async function federate(
  request: Request,
  env: Env,
  transport: FetchKeys = fetchKeys,
): Promise<Response> {
  const input = await body(request);
  const assertion = input.oidc_token;
  if (typeof assertion !== "string" || assertion.length > 16384)
    throw new HttpError(400, "invalid_assertion");
  const proof = await verifyProof(request);
  let rules: Trust[];
  try {
    rules = JSON.parse(env.WORKLOAD_TRUST || "[]");
    if (!Array.isArray(rules)) throw new Error();
  } catch {
    throw new HttpError(503, "workload_trust_unconfigured");
  }

  // Unverified input can only select a fixed key endpoint, never a trust rule.
  let issuer;
  try {
    issuer = decodeJwt(assertion).iss;
    // The replay key hashes the compact token. Reject alternate encodings
    // of its signature bytes before recording it.
    const signature = assertion.split(".")[2];
    if (base64url.encode(base64url.decode(signature)) !== signature)
      throw new Error();
  } catch {
    throw new HttpError(401, "invalid_assertion");
  }
  const audience = env.PUBLIC_ORIGIN || new URL(request.url).origin;
  // A release exchange (`scope: "secrets:release"`) considers release rules only, and any other
  // exchange never matches one: a release rule cannot proxy and a proxy rule cannot release.
  const wantsRelease = input.scope === "secrets:release";
  rules = rules.filter(
    (rule) =>
      (Array.isArray(rule?.scopes) &&
        rule.scopes.length === 1 &&
        rule.scopes[0] === "secrets:release") === wantsRelease,
  );
  if (
    (issuer !== github && issuer !== gitlab) ||
    !rules.some((rule) => rule?.issuer === issuer && rule.audience === audience)
  )
    throw new HttpError(
      403,
      wantsRelease
        ? "release_trust_not_configured"
        : "ambiguous_workload_trust",
    );

  let payload: JWTPayload;
  try {
    ({ payload } = await jwtVerify(assertion, keySet(issuer, transport), {
      issuer,
      audience,
      algorithms: ["RS256"],
      requiredClaims: ["sub", "exp", "iat"],
      maxTokenAge: 900,
      clockTolerance: 5,
    }));
    if (
      typeof payload.sub !== "string" ||
      !payload.sub ||
      !Number.isSafeInteger(payload.exp)
    )
      throw new Error();
  } catch (error) {
    if (error instanceof HttpError) throw error;
    throw new HttpError(401, "invalid_assertion");
  }

  const matched = rules.filter((rule) => matches(rule, payload, audience));
  if (matched.length !== 1)
    throw new HttpError(403, "ambiguous_workload_trust");
  const [rule] = matched;
  const tenant = tenantId(rule.tenant);
  if (
    !Array.isArray(rule.aliases) ||
    rule.aliases.some((alias) => typeof alias !== "string") ||
    !Array.isArray(rule.scopes) ||
    rule.scopes.length !== 1 ||
    (rule.scopes[0] !== "secrets:proxy" && rule.scopes[0] !== "secrets:release")
  )
    throw new HttpError(503, "invalid_workload_trust");
  const ttl = Math.min(900, Math.max(60, rule.maxTtlSeconds || 900));
  const session: Session = {
    tenant,
    purpose: "agent",
    audience,
    agentId: await hash(
      JSON.stringify([
        issuer,
        rule.subject,
        rule.ref,
        issuer === github ? payload.repository_id : payload.project_id,
      ]),
    ),
    scopes: rule.scopes,
    aliases: rule.aliases.map((alias) => alias.toUpperCase()),
    jkt: proof.jkt,
    exp: Math.min(now() + ttl, payload.exp!),
    epoch: 0,
  };
  if (session.exp <= now()) throw new HttpError(401, "expired_assertion");
  const token = reference("as2", tenant);
  await authority(env, tenant, {
    op: "federate",
    matchedWorkloadIssuer: rule.issuer,
    session,
    proof,
    assertionHash: await hash(issuer + ":" + assertion),
    assertionExp: payload.exp,
    tokenHash: await hash(token),
  });
  return json({
    access_token: token,
    token_type: "DPoP",
    scope: session.scopes.join(" "),
    expires_in: session.exp - now(),
  });
}
