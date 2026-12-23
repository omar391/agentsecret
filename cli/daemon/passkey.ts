/**
 * WebAuthn checks for the daemon's own approval page.
 *
 * A passkey signs a hash of the exact text the owner approves, so a signature for one text is
 * worthless for any other. Every refusal is a short code; nothing from the input is repeated.
 */
import { createHash, createPublicKey, verify } from "node:crypto";

const USER_PRESENT_AND_VERIFIED = 0x05;
const CHECK_CODE_ALPHABET = "ABCDEFGHJKMNPQRSTVWXYZ0123456789";

export interface Passkey {
  credentialId: string;
  /** SubjectPublicKeyInfo, base64url. */
  publicKey: string;
}

export interface AssertionInput {
  credentialId: string;
  authenticatorData: string;
  clientDataJSON: string;
  signature: string;
}

const sha256 = (data: Buffer | string) =>
  createHash("sha256").update(data).digest();
const bytes = (value: unknown) =>
  Buffer.from(typeof value === "string" ? value : "", "base64url");

export function challengeFor(id: string, text: string): string {
  return sha256(`agentsecret-daemon-grant-v1\0${id}\0${text}`).toString(
    "base64url",
  );
}

function checkClientData(
  json: Buffer,
  expected: { type: string; origin: string; challenge: string },
): void {
  let data: Record<string, unknown> | null;
  try {
    data = JSON.parse(json.toString("utf8"));
  } catch {
    throw new Error("client_data_invalid");
  }
  if (!data || typeof data !== "object") throw new Error("client_data_invalid");
  if (data.type !== expected.type) throw new Error("type_refused");
  if (
    data.origin !== expected.origin ||
    (data.crossOrigin !== undefined && data.crossOrigin !== false) ||
    data.topOrigin !== undefined
  )
    throw new Error("origin_refused");
  if (data.challenge !== expected.challenge)
    throw new Error("signed_text_differs");
}

function publicKeyOf(passkey: Passkey) {
  let key;
  try {
    key = createPublicKey({
      key: bytes(passkey.publicKey),
      format: "der",
      type: "spki",
    });
  } catch {
    throw new Error("key_type_refused");
  }
  if (key.asymmetricKeyDetails?.namedCurve !== "prime256v1")
    throw new Error("key_type_refused");
  return key;
}

/** Check the reply to `navigator.credentials.create`. It proves nothing about who made the key. */
export function verifyCreation(
  input: Partial<Passkey> & { clientDataJSON?: unknown },
  expected: { origin: string; challenge: string },
): Passkey {
  checkClientData(bytes(input.clientDataJSON), {
    type: "webauthn.create",
    ...expected,
  });
  const passkey = {
    credentialId: String(input.credentialId),
    publicKey: String(input.publicKey),
  };
  if (!/^[A-Za-z0-9_-]{16,1400}$/.test(passkey.credentialId))
    throw new Error("credential_id_invalid");
  // Store the key as we understood it, not as it was sent.
  passkey.publicKey = publicKeyOf(passkey)
    .export({ format: "der", type: "spki" })
    .toString("base64url");
  return passkey;
}

/** Check one approval signature. Throws unless every condition holds. */
export function verifyAssertion(
  input: Partial<AssertionInput>,
  expected: { origin: string; challenge: string; passkey: Passkey },
): void {
  const clientData = bytes(input.clientDataJSON);
  const authenticator = bytes(input.authenticatorData);
  checkClientData(clientData, { type: "webauthn.get", ...expected });
  if (input.credentialId !== expected.passkey.credentialId)
    throw new Error("passkey_unknown");
  if (
    authenticator.length < 37 ||
    // A passkey belongs to a host name, whatever the port; the origin check above pins the port.
    !authenticator
      .subarray(0, 32)
      .equals(sha256(new URL(expected.origin).hostname))
  )
    throw new Error("site_refused");
  if (
    (authenticator[32]! & USER_PRESENT_AND_VERIFIED) !==
    USER_PRESENT_AND_VERIFIED
  )
    throw new Error("user_not_verified");
  const signed = Buffer.concat([authenticator, sha256(clientData)]);
  if (
    !verify(
      "sha256",
      signed,
      publicKeyOf(expected.passkey),
      bytes(input.signature),
    )
  )
    throw new Error("signature_invalid");
}

/**
 * Sixty bits that stand for one passkey in one enrolment window. The page shows it; root asks the
 * owner to type it. The window's random challenge keeps anyone from searching for a match beforehand.
 */
export function checkCode(passkey: Passkey, challenge: string): string {
  const digest = sha256(
    `agentsecret-daemon-passkey-v1\0${challenge}\0${passkey.credentialId}\0${passkey.publicKey}`,
  );
  const letters = Array.from(
    digest.subarray(0, 12),
    (byte) => CHECK_CODE_ALPHABET[byte & 31],
  ).join("");
  return letters.replace(/(.{4})(.{4})(.{4})/, "$1-$2-$3");
}
