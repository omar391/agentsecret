/**
 * Rolling CLI login families.
 *
 * A CLI login (`agentsecret login`, device code or browser loopback, client `agentsecret-cli`)
 * creates one DPoP-bound grant family. The family is detached from the owner's browser session:
 * it stays valid while the CLI keeps refreshing, and lapses after DEVICE_GRANT_IDLE_TTL without
 * a refresh. Every refresh needs a DPoP proof from the key that redeemed the login, rotates the
 * refresh token, and reusing a rotated refresh token revokes the whole family. Owner logout
 * (epoch bump), owner revocation by grant id and `logout --remote` end it at once.
 */
export const DEVICE_CLIENT_ID = "agentsecret-cli";
/** A family lapses this long after its last successful refresh. */
export const DEVICE_GRANT_IDLE_TTL = 14 * 86400;
/** Access tokens issued to a family last at most this long. */
export const DEVICE_ACCESS_TTL = 3600;
export const DEVICE_REFRESH_PREFIX = "dr2";
import type { ConfigureGrant } from "./configure";

export interface DeviceGrant {
  clientId: string;
  tenant: string;
  audience: string;
  epoch: number;
  /** DPoP key thumbprint; every session and refresh of the family must use this key. */
  jkt: string;
  aliases: string[];
  scopes: string[];
  /** Frozen at consent: a policy edit still needs a fresh login. */
  policyBindings: Record<string, string>;
  policyRevisions: Record<string, string>;
  /**
   * Digest of the owner browser session that approved the login. Its expiry does not end the
   * family, but revoking it (or a rotation ancestor of it) does.
   */
  approvedBy: string;
  /**
   * Rotation root of that browser session (the digest it was first signed in with). Revoking
   * any rotation of the browser session, older or newer than `approvedBy`, ends the family.
   * Absent on families created before it was recorded.
   */
  approvedRoot?: string;
  /** First-use approval identity shared by every session of the family. */
  proxyGrantId?: string;
  createdAt: number;
  lastUsedAt: number;
  rotationCount: number;
  /** Idle deadline: moves to now + DEVICE_GRANT_IDLE_TTL on each refresh. */
  exp: number;
  /**
   * Owner-set limits of a `secrets:configure` login, frozen at approval. Present only when the
   * owner ticked the configure grant; the CLI can never widen them.
   */
  configure?: ConfigureGrant;
  /** What this login created through `secrets:configure`, newest last (bounded). */
  created?: Array<{
    kind: "alias" | "vault_connection";
    name: string;
    at: number;
  }>;
}

/** Stored under `device-refresh:<hash>` for each refresh token a family has issued. */
export interface DeviceRefreshRecord {
  grantId: string;
  /** Spent: redeeming it again is reuse, unless its successor was never used (lost response). */
  rotated: boolean;
  /** Hash of the refresh token issued in exchange for this one, once it is spent. */
  successorHash?: string;
  /** Hash of the access token issued together with this refresh token. */
  sessionHash?: string;
}
