/**
 * Credential release (`secrets:release`): the one path where a caller receives a key itself.
 *
 * Three callers can reach it, each off until the owner turns it on: a trusted CI workload (its
 * trust rule plus the alias's `release`), an approved CLI login (the release right ticked on the
 * approval page plus the alias's `agentRelease`), and a hosted MCP connector (`agentRelease` plus
 * its own approval). A connector never gets the value in a tool result, which would put it in the
 * model's context and transcript. It gets a one-time code bound to a key the CLI beside the agent
 * holds, and only that CLI can exchange the code.
 *
 * A workload federated from a release trust rule can ask for the value of an alias whose policy
 * opts in with `release`. A static release hands out the stored value. A cloudflare-mint release
 * uses the stored value as a parent token and mints a child token at Cloudflare with exactly the
 * account, permission groups and resources the owner wrote into the policy, expiring after the
 * policy's TTL. The child's id is recorded so a revoke deletes it at once and the authority alarm
 * deletes any child that reached its expiry unrevoked. Values never enter an audit record.
 */
import type { Env, Principal, SecretPolicy } from "../types";
import { authority } from "../state/authority-kernel";
import { resolveSecret } from "../vaults/manager";
import type { Envelope } from "../vaults/encryption";
import { pinnedFetch } from "./pinned-fetch";
import {
  hash,
  HttpError,
  json,
  random,
  reference,
  referenceTenant,
} from "./primitives";
import { verifyProof } from "../../protocol/dpop";

export const CLOUDFLARE_API = "https://api.cloudflare.com/client/v4";
const CLOUDFLARE_ID = /^[0-9a-f]{32}$/;

type Transport = (url: string, init: RequestInit) => Promise<Response>;
const transport: Transport = (url, init) =>
  pinnedFetch(url, init, { maxResponseBodyBytes: 64 * 1024 });

async function cloudflare(
  method: "POST" | "DELETE",
  path: string,
  parentToken: string,
  body?: unknown,
): Promise<{ status: number; data: any }> {
  if (!parentToken || /[\r\n\s]/.test(parentToken) || parentToken.length > 1024)
    throw new HttpError(502, "invalid_credential_value");
  let response: Response;
  try {
    response = await transport(CLOUDFLARE_API + path, {
      method,
      headers: {
        Authorization: "Bearer " + parentToken,
        Accept: "application/json",
        ...(body !== undefined && { "Content-Type": "application/json" }),
      },
      ...(body !== undefined && { body: JSON.stringify(body) }),
      redirect: "manual",
      signal: AbortSignal.timeout(10_000),
    });
  } catch {
    throw new HttpError(502, "release_upstream_unavailable");
  }
  let data: any = null;
  try {
    data = await response.json();
  } catch {
    data = null;
  }
  return { status: response.status, data };
}

/** Mint a child token; returns its id and value. Never logs or audits the value. */
export async function mintCloudflareToken(
  parentToken: string,
  mint: NonNullable<NonNullable<SecretPolicy["release"]>["mint"]>,
  name: string,
  expiresAt: number,
): Promise<{ id: string; value: string }> {
  const { status, data } = await cloudflare(
    "POST",
    `/accounts/${mint.accountId}/tokens`,
    parentToken,
    {
      name,
      policies: [
        {
          effect: "allow",
          resources: mint.resources,
          permission_groups: mint.permissionGroups.map((id) => ({ id })),
        },
      ],
      expires_on: new Date(expiresAt * 1000)
        .toISOString()
        .replace(/\.\d{3}Z$/, "Z"),
    },
  );
  if (status === 429 || status >= 500)
    throw new HttpError(502, "release_upstream_unavailable");
  if (status < 200 || status >= 300 || data?.success !== true)
    throw new HttpError(403, "release_mint_refused");
  const id = data?.result?.id;
  const value = data?.result?.value;
  if (
    typeof id !== "string" ||
    !CLOUDFLARE_ID.test(id) ||
    typeof value !== "string" ||
    value.length < 20 ||
    value.length > 1024 ||
    /[\s]/.test(value)
  )
    throw new HttpError(502, "release_upstream_invalid");
  return { id, value };
}

/** Delete a child token. A token Cloudflare no longer knows counts as gone. */
export async function deleteCloudflareToken(
  parentToken: string,
  accountId: string,
  tokenId: string,
): Promise<"deleted" | "gone"> {
  if (!CLOUDFLARE_ID.test(accountId) || !CLOUDFLARE_ID.test(tokenId))
    throw new HttpError(400, "invalid_child_token");
  const { status } = await cloudflare(
    "DELETE",
    `/accounts/${accountId}/tokens/${tokenId}`,
    parentToken,
  );
  if (status >= 200 && status < 300) return "deleted";
  if (status === 404) return "gone";
  throw new HttpError(502, "release_upstream_unavailable");
}

const PICKUP_PREFIX = "pk1";

type Target = {
  policy: SecretPolicy;
  vault: Envelope | null;
  connection:
    ({ id: string; revision: number } & Record<string, unknown>) | null;
};

async function storedValue(tenant: string, target: Target, env: Env) {
  const value = await resolveSecret(
    tenant,
    target.policy,
    target.vault,
    env,
    (target.connection as never) || undefined,
  );
  if (!value || value.length > 64 * 1024)
    throw new HttpError(502, "invalid_credential_value");
  return value;
}

function exactKeys(input: Record<string, unknown>, keys: string) {
  if (!input || Object.keys(input).sort().join(",") !== keys)
    throw new HttpError(400, "invalid_credential_request");
}

/** POST /api/agent/credentials/status {alias} */
export async function releaseStatus(
  principal: Principal,
  input: Record<string, unknown>,
  env: Env,
): Promise<Response> {
  exactKeys(input, "alias");
  return json(
    await authority(env, principal.tenant, {
      op: "release_status",
      principal,
      alias: input.alias,
    }),
  );
}

/** POST /api/agent/credentials/issue {alias}: the value is in this response only. */
export async function releaseIssue(
  principal: Principal,
  input: Record<string, unknown>,
  env: Env,
): Promise<Response> {
  exactKeys(input, "alias");
  return release(
    principal.tenant,
    { op: "release_issue", principal, alias: input.alias },
    { principal },
    env,
  );
}

/**
 * MCP tool `request_secret_pickup`: a one-time code for the holder of `recipient_key`. The code
 * is safe to show in a transcript, because redeeming it needs that key.
 */
export async function createPickup(
  principal: Principal,
  input: { secret_alias?: unknown; recipient_key?: unknown },
  origin: string,
  env: Env,
) {
  await authority(env, principal.tenant, {
    op: "rate",
    key: "release-pickup:" + principal.connectorGrantId,
    limit: 20,
  });
  const code = reference(PICKUP_PREFIX, principal.tenant);
  const { expiresAt } = await authority<{ expiresAt: number }>(
    env,
    principal.tenant,
    {
      op: "release_pickup_create",
      principal,
      alias: String(input.secret_alias ?? "").toUpperCase(),
      recipient: input.recipient_key,
      codeHash: await hash(code),
    },
  );
  return {
    pickup_code: code,
    expires_at: expiresAt,
    next: `Run in the container that made recipient_key: agentsecret credential pickup --server ${origin} --recipient <recipient_key> --code <pickup_code> (--out-file <new path> | --env <NAME> -- <command> [args]). The code works once. Never print the key.`,
  };
}

/** POST /api/agent/credentials/pickup {code}, with a DPoP proof from the recipient key. */
export async function redeemPickup(
  request: Request,
  input: Record<string, unknown>,
  requestHash: string,
  env: Env,
): Promise<Response> {
  exactKeys(input, "code");
  const proof = await verifyProof(request, undefined, requestHash);
  const tenant = referenceTenant(input.code, PICKUP_PREFIX);
  await authority(env, tenant, {
    op: "rate",
    key:
      "release-redeem:" +
      (await hash(request.headers.get("CF-Connecting-IP") || "local")),
    limit: 20,
  });
  return release(
    tenant,
    {
      op: "release_pickup_redeem",
      codeHash: await hash(input.code as string),
      proof,
    },
    { pickupKey: proof.jkt },
    env,
  );
}

/** Record the release, resolve or mint the value, settle the record, then answer with the value. */
async function release(
  tenant: string,
  begin: { op: string } & Record<string, unknown>,
  owner: { principal: Principal } | { pickupKey: string },
  env: Env,
): Promise<Response> {
  const credentialId = "crd_" + random(24);
  const issued = await authority<
    Target & { expiresAt: number; kind: "static" | "cloudflare-mint" }
  >(env, tenant, { ...begin, credentialId });
  const complete = (outcome: "issued" | "failed", childTokenId?: string) =>
    authority(env, tenant, {
      op: "release_complete",
      ...owner,
      credentialId,
      outcome,
      ...(childTokenId && { childTokenId }),
    });
  let value: string;
  let childTokenId: string | undefined;
  try {
    const stored = await storedValue(tenant, issued, env);
    if (issued.kind === "cloudflare-mint") {
      const child = await mintCloudflareToken(
        stored,
        issued.policy.release!.mint!,
        "asec-" + credentialId,
        issued.expiresAt,
      );
      value = child.value;
      childTokenId = child.id;
    } else value = stored;
  } catch (error) {
    await complete("failed").catch(() => undefined);
    throw error instanceof HttpError
      ? error
      : new HttpError(502, "release_upstream_unavailable");
  }
  try {
    await complete("issued", childTokenId);
  } catch (error) {
    // The child was minted but could not be recorded: delete it now rather than hand out a
    // credential the broker cannot revoke or clean up.
    if (childTokenId)
      await storedValue(tenant, issued, env)
        .then((parent) =>
          deleteCloudflareToken(
            parent,
            issued.policy.release!.mint!.accountId,
            childTokenId!,
          ),
        )
        .catch(() => undefined);
    throw error instanceof HttpError
      ? error
      : new HttpError(503, "release_unavailable");
  }
  return json({
    credentialId,
    value,
    expiresAt: issued.expiresAt,
    kind: issued.kind === "cloudflare-mint" ? "minted" : "static",
  });
}

/**
 * POST /api/agent/credentials/revoke {credentialId}. A minted child is deleted at Cloudflare; a
 * static value cannot be ended here and answers `not_revocable` (it lives until rotated).
 */
export async function releaseRevoke(
  principal: Principal,
  input: Record<string, unknown>,
  env: Env,
): Promise<Response> {
  exactKeys(input, "credentialId");
  const decision = await authority<
    | { status: "revoked" | "gone" | "not_revocable" }
    | (Target & {
        status: "delete_child";
        childTokenId: string;
        accountId: string;
      })
  >(env, principal.tenant, {
    op: "release_revoke",
    principal,
    credentialId: input.credentialId,
  });
  if (decision.status !== "delete_child")
    return json({ status: decision.status });
  const parent = await storedValue(principal.tenant, decision, env);
  await deleteCloudflareToken(
    parent,
    decision.accountId,
    decision.childTokenId,
  );
  return json(
    await authority(env, principal.tenant, {
      op: "release_revoke_complete",
      principal,
      credentialId: input.credentialId,
    }),
  );
}
