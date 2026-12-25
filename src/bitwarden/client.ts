import type { VaultConfig } from "../types";
type BitwardenConfig = Extract<VaultConfig, { type: "bitwarden" }>;
import { HttpError } from "../security/primitives";
import { pinnedFetch } from "../security/pinned-fetch";
import * as bitwarden from "../../protocol/bitwarden";

export {
  accessTokenKey,
  decryptBitwarden,
  encryptBitwarden,
  formEncoded,
  hmac,
  isBitwardenAccessToken,
} from "../../protocol/bitwarden";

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
export const providerJson = (url: string, init: RequestInit) =>
  bitwarden.providerJson(providerFetch, url, init);

const signIn = (config: BitwardenConfig) =>
  bitwarden.bitwardenSession(providerFetch, config);

export async function resolveBitwarden(
  config: BitwardenConfig,
  secretId: string,
): Promise<string> {
  if (!bitwarden.UUID.test(secretId))
    throw new HttpError(400, "invalid_bitwarden_configuration");
  return bitwarden.readSecret(providerFetch, await signIn(config), secretId);
}

/**
 * Run before a Bitwarden connection is saved: refuse a token that Bitwarden rejects or that cannot
 * work, and give a machine account without a project one to write to.
 *
 * Nothing else stops the save. An outage, or a project that cannot be made now, leaves a complete
 * connection: reading needs no new project, and creating a secret chooses or makes one again, with
 * its own error.
 */
export async function prepareBitwardenProject(
  config: BitwardenConfig,
): Promise<void> {
  // Every Secrets Manager access token starts "0.". Anything else is not one: it is stored as
  // before, without a provider request, and refused when it is first used.
  if (!config.accessToken.startsWith("0.")) return;
  let session: bitwarden.BitwardenSession;
  try {
    session = await signIn(config);
  } catch (error) {
    if (bitwarden.refusedByBitwarden(error))
      throw new HttpError(400, "bitwarden_token_rejected");
    // 400: the token cannot work, such as a truncated or garbled one.
    const { status, code } = error as HttpError;
    if (status === 400 || code === "invalid_bitwarden_encrypted_payload")
      throw error;
    return;
  }
  await bitwarden.ensureProject(providerFetch, session).catch(() => {});
}

/**
 * Create one Secrets Manager secret in the chosen project (see `chooseProject`) and verify it by
 * reading it back. A read-only project is refused by Bitwarden itself.
 */
export async function createBitwardenSecret(
  config: BitwardenConfig,
  title: string,
  value: string,
): Promise<{ reference: string; verified: boolean }> {
  const session = await signIn(config);
  const project = await bitwarden.chooseProject(providerFetch, session);
  const reference = await bitwarden.createSecret(
    providerFetch,
    session,
    project.id,
    title,
    value,
  );
  return { reference, verified: true };
}
