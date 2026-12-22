import type { VaultConfig } from "../types";
type BitwardenConfig = Extract<VaultConfig, { type: "bitwarden" }>;
import { encoder, unbase64, HttpError, readText } from "../security/primitives";
import { pinnedFetch } from "../security/pinned-fetch";

/** Send provider credentials only to an HTTPS destination bound to checked DNS answers. */
export async function providerFetch(
  url: string,
  init: RequestInit,
): Promise<Response> {
  try {
    return await pinnedFetch(
      url,
      { ...init, redirect: "manual" },
      { allowNonStandardPort: true },
    );
  } catch {
    throw new HttpError(502, "vault_provider_unavailable");
  }
}
export async function hmac(
  key: Uint8Array,
  data: Uint8Array,
): Promise<Uint8Array> {
  const imported = await crypto.subtle.importKey(
    "raw",
    new Uint8Array(key).buffer,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  return new Uint8Array(
    await crypto.subtle.sign("HMAC", imported, new Uint8Array(data).buffer),
  );
}
function concat(...arrays: Uint8Array[]) {
  const result = new Uint8Array(arrays.reduce((sum, a) => sum + a.length, 0));
  let at = 0;
  for (const a of arrays) {
    result.set(a, at);
    at += a.length;
  }
  return result;
}
/** Bitwarden SDK derive_shareable_key(seed, "accesstoken", Some("sm-access-token")). */
export async function accessTokenKey(seed: Uint8Array): Promise<Uint8Array> {
  if (seed.length !== 16) throw new HttpError(400, "invalid_bitwarden_seed");
  const prk = await hmac(encoder.encode("bitwarden-accesstoken"), seed);
  const info = encoder.encode("sm-access-token");
  const first = await hmac(prk, concat(info, new Uint8Array([1])));
  return concat(
    first,
    await hmac(prk, concat(first, info, new Uint8Array([2]))),
  );
}
/** Only authenticated AES256-CBC/HMAC-SHA256 EncString type 2 is accepted. */
export async function decryptBitwarden(
  value: string,
  key: Uint8Array,
): Promise<string> {
  try {
    if (key.length !== 64 || !value.startsWith("2.")) throw new Error();
    const parts = value.slice(2).split("|");
    if (parts.length !== 3) throw new Error();
    const [iv, ciphertext, mac] = parts.map(unbase64);
    if (
      iv.length !== 16 ||
      mac.length !== 32 ||
      !ciphertext.length ||
      ciphertext.length % 16
    )
      throw new Error();
    const authenticationKey = await crypto.subtle.importKey(
      "raw",
      new Uint8Array(key.slice(32)).buffer,
      { name: "HMAC", hash: "SHA-256" },
      false,
      ["verify"],
    );
    if (
      !(await crypto.subtle.verify(
        "HMAC",
        authenticationKey,
        new Uint8Array(mac).buffer,
        new Uint8Array(concat(iv, ciphertext)).buffer,
      ))
    )
      throw new Error();
    const encryptionKey = await crypto.subtle.importKey(
      "raw",
      new Uint8Array(key.slice(0, 32)).buffer,
      "AES-CBC",
      false,
      ["decrypt"],
    );
    return new TextDecoder("utf-8", { fatal: true, ignoreBOM: false }).decode(
      await crypto.subtle.decrypt(
        { name: "AES-CBC", iv: new Uint8Array(iv).buffer },
        encryptionKey,
        new Uint8Array(ciphertext).buffer,
      ),
    );
  } catch {
    throw new HttpError(502, "bitwarden_decryption_failed");
  }
}
export async function providerJson(
  url: string,
  init: RequestInit,
): Promise<Record<string, any>> {
  let response: Response;
  try {
    response = await providerFetch(url, init);
  } catch {
    throw new HttpError(502, "vault_provider_unavailable");
  }
  if (!response.ok) {
    await response.body?.cancel();
    throw new HttpError(502, "vault_provider_rejected_request");
  }
  try {
    const value = JSON.parse(await readText(response, 1024 * 1024));
    if (!value || typeof value !== "object") throw new Error();
    return value;
  } catch {
    throw new HttpError(502, "invalid_vault_response");
  }
}
/**
 * Encode an OAuth form request as a string. The pinned TLS transport accepts
 * only string request bodies, so callers must never pass URLSearchParams here.
 */
export function formEncoded(fields: Record<string, string>): string {
  return new URLSearchParams(fields).toString();
}
const UUID = /^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/i;
const ACCESS_TOKEN =
  /^0\.([0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12})\.([^.:]+):([^:]+)$/i;
/** Local shape check for a machine-account access token; no provider request. */
export function isBitwardenAccessToken(token: string): boolean {
  return ACCESS_TOKEN.test(token);
}
interface BitwardenSession {
  accessToken: string;
  organization: string;
  organizationKey: Uint8Array;
  apiUrl: string;
}
/** Exchange a machine-account access token for an API token and the organization key. */
async function bitwardenSession(
  config: BitwardenConfig,
): Promise<BitwardenSession> {
  const match = ACCESS_TOKEN.exec(config.accessToken);
  if (!match) throw new HttpError(400, "invalid_bitwarden_configuration");
  const tokenKey = await accessTokenKey(unbase64(match[3]));
  const auth = await providerJson(
    (config.identityUrl || "https://identity.bitwarden.com") + "/connect/token",
    {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded" },
      body: formEncoded({
        grant_type: "client_credentials",
        client_id: match[1],
        client_secret: match[2],
        scope: "api.secrets",
      }),
    },
  );
  if (
    typeof auth.access_token !== "string" ||
    typeof auth.encrypted_payload !== "string"
  )
    throw new HttpError(502, "invalid_bitwarden_response");
  let payload: { encryptionKey: string };
  let organization: string;
  try {
    payload = JSON.parse(
      await decryptBitwarden(auth.encrypted_payload, tokenKey),
    );
    const token = JSON.parse(
      new TextDecoder().decode(unbase64(auth.access_token.split(".")[1])),
    );
    organization = token.organization;
    if (typeof organization !== "string" || !UUID.test(organization))
      throw new Error();
  } catch {
    throw new HttpError(502, "invalid_bitwarden_encrypted_payload");
  }
  const organizationKey = unbase64(payload.encryptionKey);
  if (organizationKey.length !== 64)
    throw new HttpError(502, "invalid_bitwarden_encrypted_payload");
  return {
    accessToken: auth.access_token,
    organization,
    organizationKey,
    apiUrl: config.apiUrl || "https://api.bitwarden.com",
  };
}
async function readSecret(
  session: BitwardenSession,
  secretId: string,
): Promise<string> {
  const secret = await providerJson(session.apiUrl + "/secrets/" + secretId, {
    headers: {
      Authorization: "Bearer " + session.accessToken,
      Accept: "application/json",
    },
  });
  if (
    secret.id !== secretId ||
    secret.organizationId !== session.organization ||
    typeof secret.value !== "string"
  )
    throw new HttpError(502, "invalid_bitwarden_response");
  return decryptBitwarden(secret.value, session.organizationKey);
}
export async function resolveBitwarden(
  config: BitwardenConfig,
  secretId: string,
): Promise<string> {
  if (!UUID.test(secretId))
    throw new HttpError(400, "invalid_bitwarden_configuration");
  return readSecret(await bitwardenSession(config), secretId);
}
/** Authenticated AES256-CBC/HMAC-SHA256 EncString type 2, the only form this adapter reads. */
export async function encryptBitwarden(
  value: string,
  key: Uint8Array,
): Promise<string> {
  if (key.length !== 64) throw new HttpError(500, "invalid_bitwarden_key");
  const iv = crypto.getRandomValues(new Uint8Array(16));
  const encryptionKey = await crypto.subtle.importKey(
    "raw",
    new Uint8Array(key.slice(0, 32)).buffer,
    "AES-CBC",
    false,
    ["encrypt"],
  );
  const ciphertext = new Uint8Array(
    await crypto.subtle.encrypt(
      { name: "AES-CBC", iv: new Uint8Array(iv).buffer },
      encryptionKey,
      new Uint8Array(encoder.encode(value)).buffer,
    ),
  );
  const mac = await hmac(key.slice(32), concat(iv, ciphertext));
  const b64 = (bytes: Uint8Array) => btoa(String.fromCharCode(...bytes));
  return "2." + b64(iv) + "|" + b64(ciphertext) + "|" + b64(mac);
}
/**
 * Create one Secrets Manager secret in the only project the machine account can see and verify
 * it by reading it back. Returns the new secret's UUID; the value never leaves this function
 * except encrypted to Bitwarden. No project or more than one is refused rather than guessed; a
 * read-only project is refused by Bitwarden itself. If the read-back fails after Bitwarden
 * accepted the create, the secret stays there and the outcome is reported as unknown.
 */
export async function createBitwardenSecret(
  config: BitwardenConfig,
  title: string,
  value: string,
): Promise<{ reference: string; verified: boolean }> {
  const session = await bitwardenSession(config);
  const headers = {
    Authorization: "Bearer " + session.accessToken,
    Accept: "application/json",
  };
  const projects = await providerJson(
    session.apiUrl + "/organizations/" + session.organization + "/projects",
    { headers },
  );
  const listed = Array.isArray(projects.data) ? projects.data : [];
  if (listed.length !== 1)
    throw new HttpError(409, "bitwarden_project_ambiguous");
  const project = listed[0];
  if (
    !project ||
    typeof project.id !== "string" ||
    !UUID.test(project.id) ||
    (project.organizationId !== undefined &&
      project.organizationId !== session.organization)
  )
    throw new HttpError(502, "invalid_bitwarden_response");
  const created = await providerJson(
    session.apiUrl + "/organizations/" + session.organization + "/secrets",
    {
      method: "POST",
      headers: { ...headers, "Content-Type": "application/json" },
      body: JSON.stringify({
        key: await encryptBitwarden(title.trim(), session.organizationKey),
        value: await encryptBitwarden(value, session.organizationKey),
        note: await encryptBitwarden("", session.organizationKey),
        projectIds: [project.id],
      }),
    },
  );
  const id = created.id;
  if (
    typeof id !== "string" ||
    !UUID.test(id) ||
    created.organizationId !== session.organization
  )
    throw new HttpError(502, "save_outcome_unknown");
  let readBack: string;
  try {
    readBack = await readSecret(session, id);
  } catch {
    throw new HttpError(502, "save_outcome_unknown");
  }
  if (readBack !== value) throw new HttpError(502, "save_outcome_unknown");
  return { reference: id.toLowerCase(), verified: true };
}
