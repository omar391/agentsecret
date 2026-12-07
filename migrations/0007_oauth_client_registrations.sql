CREATE TABLE IF NOT EXISTS oauth_client_registrations (
  client_id TEXT PRIMARY KEY,
  metadata TEXT NOT NULL,
  peer_hash TEXT NOT NULL,
  expires_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS oauth_client_registrations_expiry
  ON oauth_client_registrations (expires_at);

CREATE TABLE IF NOT EXISTS oauth_client_registration_rate (
  bucket INTEGER NOT NULL,
  peer_hash TEXT NOT NULL,
  hits INTEGER NOT NULL,
  PRIMARY KEY (bucket, peer_hash)
);

ALTER TABLE oauth_transactions ADD COLUMN connector_return_to TEXT;
