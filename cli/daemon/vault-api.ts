/** One short-lived Secrets Manager session per operation. No cached values. */
import { readFileSync } from "node:fs";
import {
  bitwardenSession,
  readSecretDetails,
  type BitwardenSession,
  type SecretDetails,
  type Transport,
} from "../../protocol/bitwarden";

export function openValue(value: unknown): string {
  if (
    typeof value !== "string" ||
    !value ||
    value.includes("\0") ||
    Buffer.byteLength(value) > 8192 ||
    Buffer.from(value).toString() !== value
  )
    throw new Error("secret_value_unusable");
  const key = /(?<![A-Za-z0-9_-])sk-[A-Za-z0-9_-]{16,}/;
  if (key.test(value)) throw new Error("secret_looks_like_ai_key");
  // JSON escapes can hide a prefix or its boundary. Walk without recursion.
  const pending: unknown[] = [];
  try {
    pending.push(JSON.parse(value));
  } catch {
    return value;
  }
  while (pending.length) {
    const item = pending.pop();
    if (typeof item === "string" && key.test(item))
      throw new Error("secret_looks_like_ai_key");
    if (item && typeof item === "object") pending.push(...Object.values(item));
  }
  return value;
}

/** A stream has no replayable source. Fetch must not resend a create on HTTP 421. */
export const vaultFetch: Transport = (url, init) => {
  if (
    init.method === "POST" &&
    typeof init.body === "string" &&
    !url.endsWith("/connect/token")
  ) {
    const once = {
      ...init,
      body: new Response(init.body).body,
      duplex: "half",
    };
    return fetch(url, once);
  }
  return fetch(url, init);
};

export class VaultApi {
  #busy = false;
  #reads: number[] = [];
  constructor(
    private readonly options: {
      tokenFile: string;
      server?: string;
      fetch: Transport;
      tick: () => number;
    },
  ) {}

  transport(deadlineMs = 45_000): Transport {
    const signal = AbortSignal.timeout(deadlineMs);
    return (url, init) => {
      if (!url.startsWith("https://")) throw new Error("vault_not_https");
      return this.options.fetch(url, { ...init, redirect: "error", signal });
    };
  }

  session(transport: Transport): Promise<BitwardenSession> {
    const { tokenFile, server } = this.options;
    return bitwardenSession(transport, {
      accessToken: readFileSync(tokenFile, "utf8").trim(),
      ...(server && {
        apiUrl: `${server}/api`,
        identityUrl: `${server}/identity`,
      }),
    });
  }

  #reserveRead(): void {
    const now = this.options.tick();
    this.#reads = this.#reads.filter((at) => now - at < 60_000);
    if (this.#reads.length >= 10) throw new Error("too_many_requests");
    this.#reads.push(now);
  }

  async readDetails(id: string): Promise<SecretDetails> {
    if (this.#busy) throw new Error("vault_busy");
    this.#reserveRead();
    this.#busy = true;
    try {
      const transport = this.transport(35_000);
      let session: BitwardenSession;
      let secret: SecretDetails;
      try {
        session = await this.session(transport);
        secret = await readSecretDetails(transport, session, id);
      } catch (error) {
        const code = (error as { code?: string }).code;
        if (
          code === "invalid_bitwarden_response" ||
          code === "bitwarden_decryption_failed" ||
          code === "invalid_vault_response"
        )
          throw new Error("vault_reply_invalid");
        throw new Error("vault_unavailable");
      }
      return secret;
    } finally {
      this.#busy = false;
    }
  }
}
