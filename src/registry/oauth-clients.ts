import type { RegistryDatabase } from "./database";
import { HttpError, hash } from "../security/primitives";

export const REGISTRATION_TTL = 7 * 86400;
export const REGISTRATION_LIMIT = 1000;
export const REGISTRATION_RATE_LIMIT = 10;
export const REGISTRATION_PEER_LIMIT = 50;
const MAX_PEERS_PER_MINUTE = 4096;

export interface PublicClientMetadata {
  name?: string;
  redirectUris: string[];
  scopes: string[];
}

export async function limitRegistrations(db: RegistryDatabase, peer: string) {
  const peerHash = await hash(peer);
  const [, admitted] = await db.batch([
    db.prepare(
      "DELETE FROM oauth_client_registration_rate WHERE bucket < unixepoch() / 60",
    ),
    db
      .prepare(
        `INSERT INTO oauth_client_registration_rate (bucket, peer_hash, hits)
       SELECT unixepoch() / 60, ?, 1
       WHERE EXISTS (SELECT 1 FROM oauth_client_registration_rate WHERE bucket = unixepoch() / 60 AND peer_hash = ?)
          OR (SELECT COUNT(*) FROM oauth_client_registration_rate WHERE bucket = unixepoch() / 60) < ?
       ON CONFLICT (bucket, peer_hash) DO UPDATE SET hits = hits + 1
       WHERE hits < ?
       RETURNING hits`,
      )
      .bind(peerHash, peerHash, MAX_PEERS_PER_MINUTE, REGISTRATION_RATE_LIMIT),
  ]);
  if (!admitted.results.length) throw new HttpError(429, "rate_limited");
}

export async function insertRegistration(
  db: RegistryDatabase,
  id: string,
  metadata: PublicClientMetadata,
  peer: string,
) {
  const peerHash = await hash(peer);
  const [, inserted] = await db.batch([
    db.prepare(
      "DELETE FROM oauth_client_registrations WHERE expires_at <= unixepoch()",
    ),
    db
      .prepare(
        `INSERT INTO oauth_client_registrations (client_id, metadata, peer_hash, expires_at)
       SELECT ?, ?, ?, unixepoch() + ?
       WHERE (SELECT COUNT(*) FROM oauth_client_registrations WHERE expires_at > unixepoch()) < ?
         AND (SELECT COUNT(*) FROM oauth_client_registrations
              WHERE peer_hash = ? AND expires_at > unixepoch()) < ?
       RETURNING client_id`,
      )
      .bind(
        id,
        JSON.stringify(metadata),
        peerHash,
        REGISTRATION_TTL,
        REGISTRATION_LIMIT,
        peerHash,
        REGISTRATION_PEER_LIMIT,
      ),
  ]);
  if (!inserted.results.length)
    throw new HttpError(503, "registration_capacity_reached");
}

export async function findRegistration(db: RegistryDatabase, id: string) {
  const metadata = await db
    .prepare(
      "SELECT metadata FROM oauth_client_registrations WHERE client_id = ? AND expires_at > unixepoch()",
    )
    .bind(id)
    .first<string>("metadata");
  return metadata === null
    ? undefined
    : (JSON.parse(metadata) as PublicClientMetadata);
}

export async function renewRegistration(db: RegistryDatabase, id: string) {
  const result = await db
    .prepare(
      `UPDATE oauth_client_registrations
     SET expires_at = MAX(expires_at, unixepoch() + ?)
     WHERE client_id = ? AND expires_at > unixepoch()
     RETURNING client_id`,
    )
    .bind(REGISTRATION_TTL, id)
    .run();
  return result.results.length === 1;
}
