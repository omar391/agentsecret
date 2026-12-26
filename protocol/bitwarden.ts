/**
 * Bitwarden Secrets Manager over HTTPS, shared by the broker and the Mac daemon (MIT).
 *
 * It opens no connection by itself: the caller passes a `Transport`, which decides how requests
 * leave. The broker pins DNS answers; the daemon uses Node's own fetch.
 */
import {
  encoder,
  unbase64,
  HttpError,
  readText,
} from "../src/security/primitives";

export type Transport = (url: string, init: RequestInit) => Promise<Response>;
export interface BitwardenCredential {
  accessToken: string;
  apiUrl?: string;
  identityUrl?: string;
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
  preserveBom = false,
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
    return new TextDecoder("utf-8", {
      fatal: true,
      ignoreBOM: preserveBom,
    }).decode(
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
  transport: Transport,
  url: string,
  init: RequestInit,
): Promise<Record<string, any>> {
  let response: Response;
  try {
    response = await transport(url, init);
  } catch {
    throw new HttpError(502, "vault_provider_unavailable");
  }
  if (!response.ok) {
    await response.body?.cancel();
    throw Object.assign(new HttpError(502, "vault_provider_rejected_request"), {
      providerStatus: response.status,
    });
  }
  try {
    const value = JSON.parse(await readText(response, 1024 * 1024));
    if (!value || typeof value !== "object") throw new Error();
    return value;
  } catch {
    throw new HttpError(502, "invalid_vault_response");
  }
}
/** Bitwarden itself said no, so nothing was done. An outage or a server error says neither. */
export function refusedByBitwarden(error: unknown): boolean {
  const status = (error as { providerStatus?: number }).providerStatus ?? 0;
  return status >= 400 && status < 500 && status !== 429;
}
/**
 * Encode an OAuth form request as a string. The pinned TLS transport accepts
 * only string request bodies, so callers must never pass URLSearchParams here.
 */
export function formEncoded(fields: Record<string, string>): string {
  return new URLSearchParams(fields).toString();
}
export const UUID = /^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/i;
const ACCESS_TOKEN =
  /^0\.([0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12})\.([^.:]+):([^:]+)$/i;
/** Local shape check for a machine-account access token; no provider request. */
export function isBitwardenAccessToken(token: string): boolean {
  return ACCESS_TOKEN.test(token);
}
export interface BitwardenSession {
  accessToken: string;
  organization: string;
  organizationKey: Uint8Array;
  apiUrl: string;
}
/** Exchange a machine-account access token for an API token and the organization key. */
export async function bitwardenSession(
  transport: Transport,
  config: BitwardenCredential,
): Promise<BitwardenSession> {
  const match = ACCESS_TOKEN.exec(config.accessToken);
  if (!match) throw new HttpError(400, "invalid_bitwarden_configuration");
  const tokenKey = await accessTokenKey(unbase64(match[3]));
  const auth = await providerJson(
    transport,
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
async function secretRecord(
  transport: Transport,
  session: BitwardenSession,
  secretId: string,
) {
  const secret = await providerJson(
    transport,
    session.apiUrl + "/secrets/" + secretId,
    {
      headers: bearer(session),
    },
  );
  if (
    secret.id !== secretId ||
    secret.organizationId !== session.organization ||
    typeof secret.value !== "string"
  )
    throw new HttpError(502, "invalid_bitwarden_response");
  return secret;
}

export async function readSecret(
  transport: Transport,
  session: BitwardenSession,
  secretId: string,
): Promise<string> {
  const secret = await secretRecord(transport, session, secretId);
  return decryptBitwarden(secret.value, session.organizationKey);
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

/** The one project AgentSecret makes for itself, when the machine account has none. */
export const PROJECT_NAME = "agentsecret";

export interface Project {
  id: string;
  /** False when Bitwarden says this machine account may only read it. */
  write: boolean;
}

const projectsUrl = (session: BitwardenSession) =>
  session.apiUrl + "/organizations/" + session.organization + "/projects";
const bearer = (session: BitwardenSession) => ({
  Authorization: "Bearer " + session.accessToken,
  Accept: "application/json",
});

function usable(session: BitwardenSession, project: any): Project {
  if (
    !project ||
    typeof project.id !== "string" ||
    !UUID.test(project.id) ||
    (project.organizationId !== undefined &&
      project.organizationId !== session.organization)
  )
    throw new HttpError(502, "invalid_bitwarden_response");
  return { id: project.id, write: project.write !== false };
}

async function listProjects(
  transport: Transport,
  session: BitwardenSession,
): Promise<any[]> {
  const projects = await providerJson(transport, projectsUrl(session), {
    headers: bearer(session),
  });
  // Only a real empty list may lead to creating a project.
  if (!Array.isArray(projects.data))
    throw new HttpError(502, "invalid_bitwarden_response");
  return projects.data;
}

/**
 * Our own project among the listed ones: called `agentsecret`, the oldest this account may write,
 * or the oldest if it may write none. The list says which (`write`).
 */
async function ownProject(
  session: BitwardenSession,
  listed: any[],
): Promise<any> {
  const named = [];
  for (const project of listed)
    try {
      const name = await decryptBitwarden(
        project.name,
        session.organizationKey,
      );
      if (name === PROJECT_NAME) named.push(project);
    } catch {
      /* a name we cannot read is not ours */
    }
  const age = (project: any) => Date.parse(project.creationDate) || 0;
  named.sort(
    (a, b) => age(a) - age(b) || String(a.id).localeCompare(String(b.id)),
  );
  return named.find((project) => project.write !== false) ?? named[0];
}

/**
 * `POST /organizations/{id}/projects` with the encrypted name, as in bitwarden/server's
 * ProjectsController. It never deletes a project.
 */
async function createProject(
  transport: Transport,
  session: BitwardenSession,
): Promise<Project> {
  let created: Record<string, any>;
  try {
    created = await providerJson(transport, projectsUrl(session), {
      method: "POST",
      headers: { ...bearer(session), "Content-Type": "application/json" },
      body: JSON.stringify({
        name: await encryptBitwarden(PROJECT_NAME, session.organizationKey),
      }),
    });
  } catch (error) {
    if (refusedByBitwarden(error))
      throw new HttpError(409, "bitwarden_project_create_rejected");
    throw error;
  }
  const mine = usable(session, created);
  // Another call may have created one at the same moment. All of them use the same one; the other
  // stays, because deleting it could destroy a key that someone has just saved in it.
  const agreed = await listProjects(transport, session).then(
    (now) => ownProject(session, now),
    () => undefined,
  );
  return agreed ? usable(session, agreed) : mine;
}

/** When a connection is saved: create a project only for an account that sees none. */
export async function ensureProject(
  transport: Transport,
  session: BitwardenSession,
): Promise<void> {
  if (!(await listProjects(transport, session)).length)
    await createProject(transport, session);
}

/**
 * The project a new secret goes to. Exactly one visible: that one. Otherwise our own, which is
 * created if no visible project is called `agentsecret`: making it is not guessing among the
 * others.
 */
export async function chooseProject(
  transport: Transport,
  session: BitwardenSession,
): Promise<Project> {
  const listed = await listProjects(transport, session);
  if (listed.length === 1) return usable(session, listed[0]);
  const own = await ownProject(session, listed);
  return own ? usable(session, own) : createProject(transport, session);
}

/**
 * Create one secret in a project and read it back. The value leaves only encrypted to Bitwarden.
 * If the read-back fails after Bitwarden accepted the create, the secret stays there and the
 * outcome is reported as unknown.
 */
export async function createSecret(
  transport: Transport,
  session: BitwardenSession,
  projectId: string,
  title: string,
  value: string,
  onCreated?: (id: string) => void,
): Promise<string> {
  const created = await providerJson(
    transport,
    session.apiUrl + "/organizations/" + session.organization + "/secrets",
    {
      method: "POST",
      headers: { ...bearer(session), "Content-Type": "application/json" },
      body: JSON.stringify({
        key: await encryptBitwarden(title.trim(), session.organizationKey),
        value: await encryptBitwarden(value, session.organizationKey),
        note: await encryptBitwarden("", session.organizationKey),
        projectIds: [projectId],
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
  onCreated?.(id.toLowerCase());
  let readBack: string;
  try {
    readBack = await readSecret(transport, session, id);
  } catch {
    throw new HttpError(502, "save_outcome_unknown");
  }
  if (readBack !== value) throw new HttpError(502, "save_outcome_unknown");
  return id.toLowerCase();
}

export interface SecretDetails {
  id: string;
  name: string;
  value: string;
  /** Original ciphertext, returned unchanged in a replacement. */
  key: string;
  note: string;
  projectIds: string[];
  revisionDate: string;
  write: boolean;
}

export async function readSecretDetails(
  transport: Transport,
  session: BitwardenSession,
  id: string,
): Promise<SecretDetails> {
  const secret = await secretRecord(transport, session, id);
  if (
    typeof secret.key !== "string" ||
    typeof secret.note !== "string" ||
    !Array.isArray(secret.projects) ||
    typeof secret.write !== "boolean" ||
    typeof secret.revisionDate !== "string" ||
    !Number.isFinite(Date.parse(secret.revisionDate))
  )
    throw new HttpError(502, "invalid_bitwarden_response");
  return {
    id,
    name: await decryptBitwarden(secret.key, session.organizationKey),
    value: await decryptBitwarden(secret.value, session.organizationKey, true),
    key: secret.key,
    note: secret.note,
    projectIds: secret.projects.map(
      (project: unknown) => usable(session, project).id,
    ),
    revisionDate: secret.revisionDate,
    write: secret.write,
  };
}

/** History is optional. A version records the value written at that time. */
export async function inHistory(
  transport: Transport,
  session: BitwardenSession,
  secret: SecretDetails,
): Promise<boolean> {
  try {
    const versions = await providerJson(
      transport,
      session.apiUrl + "/secrets/" + secret.id + "/versions",
      { headers: bearer(session) },
    );
    if (!Array.isArray(versions.data)) return false;
    for (const version of versions.data)
      if (
        version.secretId === secret.id &&
        (await decryptBitwarden(
          version.value,
          session.organizationKey,
          true,
        )) === secret.value
      )
        return true;
  } catch {
    // Missing, disabled or unreadable history cannot promise recovery.
  }
  return false;
}

/** PUT replaces the whole record. The caller must verify the result with a fresh read. */
export async function updateSecret(
  transport: Transport,
  session: BitwardenSession,
  secret: SecretDetails,
  value: string,
  beforeSend: () => void,
): Promise<void> {
  if (secret.projectIds.length !== 1)
    throw new HttpError(502, "vault_reply_invalid");
  const body = JSON.stringify({
    key: secret.key,
    value: await encryptBitwarden(value, session.organizationKey),
    note: secret.note,
    projectIds: secret.projectIds,
    valueChanged: true,
  });
  beforeSend();
  await providerJson(transport, session.apiUrl + "/secrets/" + secret.id, {
    method: "PUT",
    headers: { ...bearer(session), "Content-Type": "application/json" },
    body,
  });
}
