/**
 * AI providers the daemon may call, and the first kind of grant.
 *
 * Paths are exact. Only calls that run a model are listed, never files, keys or account settings.
 */
import type { SecretClasses } from "./classes";
import type { GrantKind } from "./grants";
import type { Vault } from "./vault";

export interface Provider {
  origin: string;
  header: "authorization" | "x-api-key";
  scheme: string;
  paths: readonly string[];
}

export const PROVIDERS: Record<string, Provider> = {
  anthropic: {
    origin: "https://api.anthropic.com",
    header: "x-api-key",
    scheme: "",
    paths: [
      "/v1/messages",
      "/v1/messages?beta=true",
      "/v1/messages/count_tokens",
      "/v1/messages/count_tokens?beta=true",
    ],
  },
  openai: {
    origin: "https://api.openai.com",
    header: "authorization",
    scheme: "Bearer ",
    paths: ["/v1/chat/completions", "/v1/responses", "/v1/embeddings"],
  },
  openrouter: {
    origin: "https://openrouter.ai",
    header: "authorization",
    scheme: "Bearer ",
    paths: ["/api/v1/chat/completions"],
  },
};

export interface AiKeyFields {
  provider: string;
  origin: string;
  paths: string[];
  secretId: string;
  secretName: string;
}

export function aiKeyKind(
  providers: Record<string, Provider>,
  vault: Vault,
  classes: SecretClasses,
): GrantKind<AiKeyFields> {
  return {
    approving: ({ secretId }) => classes.claim(secretId, "proxy"),
    async prepare(input) {
      const { provider, secretId: id, ...rest } = input;
      if (Object.keys(rest).length) throw new Error("fields_invalid");
      if (typeof provider !== "string" || !Object.hasOwn(providers, provider))
        throw new Error("provider_unknown");
      const secretId = classes.check(id, "proxy");
      return {
        provider,
        origin: providers[provider]!.origin,
        paths: [...providers[provider]!.paths],
        secretId,
        // The owner should approve a name, not only an ID. The value is not kept.
        secretName: await vault.name(secretId),
      };
    },
    lines: (fields) => [
      `Allow: use an AI key for model calls. The key itself is never handed out.`,
      `Secret: ${fields.secretName} (${fields.secretId})`,
      `Send it only to: ${fields.origin}`,
      ...fields.paths.map((path) => `Call: POST ${path}`),
    ],
  };
}
