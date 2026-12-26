/**
 * The local AI proxy. A program points its base URL here and uses its local token as the API key.
 * The proxy swaps that token for the real key and passes the provider's reply through as it arrives.
 */
import http, {
  type IncomingMessage,
  type RequestListener,
  type ServerResponse,
} from "node:http";
import https from "node:https";
import type { Grant } from "./grants";
import type { AuditLog, Usage } from "./ledger";
import type { AiKeyFields, Provider } from "./providers";
import type { Vault } from "./vault";

const MAX_BODY_BYTES = 32 * 1024 * 1024;
const MAX_CALLS_AT_ONCE = 64;
const IDLE_MS = 10 * 60_000;
const SEND = [
  "content-type",
  "content-length",
  "accept",
  "anthropic-version",
  "anthropic-beta",
  "openai-beta",
];
const RETURN =
  /^(content-type|retry-after|request-id|x-request-id|openai-processing-ms|(anthropic|x)-ratelimit-[a-z-]+)$/;

const STATUS: Record<string, number> = {
  token_refused: 401,
  daily_limit_reached: 429,
  too_many_calls_at_once: 429,
  body_too_large: 413,
  usage_not_saved: 503,
  vault_unavailable: 502,
  vault_reply_invalid: 502,
  secret_value_unusable: 502,
  provider_unreachable: 502,
  provider_reply_refused: 502,
  reply_encoded: 502,
};

/** Error shape that both OpenAI and Anthropic clients can show. */
function refuse(response: ServerResponse, code: string): void {
  if (response.headersSent) return void response.destroy();
  response.writeHead(STATUS[code] ?? 403, {
    "content-type": "application/json",
    connection: "close",
  });
  response.end(
    JSON.stringify({
      type: "error",
      error: { type: code, message: `AgentSecret: ${code}` },
    }),
  );
}

/**
 * Passes text through, but stops before the key could appear. It holds back only a tail that is the
 * start of the key, which in practice is nothing, so streaming stays immediate.
 */
export class KeyGuard {
  #held = Buffer.alloc(0);
  readonly #key: Buffer;
  constructor(key: string) {
    this.#key = Buffer.from(key);
  }
  pass(chunk: Buffer): Buffer {
    const data = this.#held.length ? Buffer.concat([this.#held, chunk]) : chunk;
    if (data.includes(this.#key)) throw new Error("key_echoed");
    let keep = Math.min(this.#key.length - 1, data.length);
    while (
      keep &&
      !data.subarray(data.length - keep).equals(this.#key.subarray(0, keep))
    )
      keep--;
    this.#held = Buffer.from(data.subarray(data.length - keep));
    return data.subarray(0, data.length - keep);
  }
  end(): Buffer {
    return this.#held;
  }
}

export function createProxy(options: {
  port: number;
  providers: Record<string, Provider>;
  vault: Vault;
  usage: Usage;
  audit: AuditLog;
  /** The live grant that owns this token; throws `token_refused` otherwise. */
  grantFor: (token: string) => Grant;
}): RequestListener {
  const { port, providers, vault, usage, audit, grantFor } = options;
  const hosts = new Set([
    `127.0.0.1:${port}`,
    `localhost:${port}`,
    `[::1]:${port}`,
  ]);
  const agents = {
    "http:": new http.Agent({ keepAlive: true }),
    "https:": new https.Agent({ keepAlive: true }),
  };
  const paths = new Set(
    Object.values(providers).flatMap((provider) => provider.paths),
  );
  let running = 0;

  /** Everything that can be decided without the vault. */
  function check(request: IncomingMessage): string {
    const { headers } = request;
    if (!hosts.has(headers.host ?? "")) throw new Error("host_refused");
    if (
      Object.keys(headers).some(
        (name) =>
          name === "origin" ||
          (name.startsWith("sec-fetch-") &&
            (name !== "sec-fetch-mode" || headers[name] !== "cors")),
      )
    )
      throw new Error("browser_refused");
    if (request.method !== "POST" || !paths.has(request.url ?? ""))
      throw new Error("path_refused");
    if (!/^application\/json\b/i.test(headers["content-type"] ?? ""))
      throw new Error("content_type_refused");
    if (Number(headers["content-length"] ?? 0) > MAX_BODY_BYTES)
      throw new Error("body_too_large");
    const key = headers["x-api-key"];
    return typeof key === "string"
      ? key
      : (headers.authorization ?? "").replace(/^Bearer /i, "");
  }

  return (request, response) => {
    const started = performance.now();
    let name: string | undefined;
    let open = false;
    const finish = (
      event: "ai_call" | "ai_refused",
      detail: { reason?: string; status?: number },
    ) => {
      if (open) {
        open = false;
        running--;
      }
      audit.write({
        event,
        grant: name,
        ms: Math.round(performance.now() - started),
        ...detail,
      });
    };
    const fail = (error: unknown) => {
      const message = error instanceof Error ? error.message : "";
      const code = /^[a-z_]{1,40}$/.test(message) ? message : "internal_error";
      finish("ai_refused", { reason: code });
      refuse(response, code);
      request.resume();
    };

    void (async () => {
      const token = check(request);
      let grant = grantFor(token);
      name = grant.name;
      const fields = grant.fields as unknown as AiKeyFields;
      const provider = providers[fields.provider];
      if (
        !provider ||
        provider.origin !== fields.origin ||
        !fields.paths.includes(request.url!)
      )
        throw new Error("path_refused");
      if (running >= MAX_CALLS_AT_ONCE)
        throw new Error("too_many_calls_at_once");
      running++;
      open = true;
      const key = await vault.value(fields.secretId);
      // The vault can take a second. Look again, then count, with no gap before sending.
      grant = grantFor(token);
      if (response.destroyed) throw new Error("caller_left");
      usage.reserve(grant.id, grant.perDay);

      const target = new URL(provider.origin);
      const headers: http.OutgoingHttpHeaders = {
        [provider.header]: provider.scheme + key,
      };
      for (const header of SEND)
        if (request.headers[header]) headers[header] = request.headers[header];
      const client = target.protocol === "https:" ? https : http;
      const agent = agents[target.protocol as keyof typeof agents];
      let done = false;
      const once = (action: () => void) => {
        if (!done) {
          done = true;
          action();
        }
      };
      const upstream = client.request(
        target,
        { path: request.url, method: "POST", headers, agent, timeout: IDLE_MS },
        (reply) => {
          const status = reply.statusCode ?? 0;
          if (status === 401 || status === 403) vault.recheck(fields.secretId); // perhaps the key was changed
          const stop = (reason: string) =>
            once(() => {
              upstream.destroy();
              fail(new Error(reason));
            });
          if (status < 200 || status > 599)
            return stop("provider_reply_refused");
          if (
            reply.headers["content-encoding"] &&
            reply.headers["content-encoding"] !== "identity"
          )
            return stop("reply_encoded");
          const guard = new KeyGuard(key);
          const safe: http.OutgoingHttpHeaders = {};
          for (const [header, value] of Object.entries(reply.headers))
            if (RETURN.test(header) && !String(value).includes(key))
              safe[header] = value;
          response.writeHead(status, safe);
          response.flushHeaders();
          reply.on("data", (chunk: Buffer) => {
            if (done) return;
            try {
              const text = guard.pass(chunk);
              if (text.length && !response.write(text)) {
                reply.pause();
                response.once("drain", () => reply.resume());
              }
            } catch {
              stop("key_echoed");
            }
          });
          reply.on("end", () =>
            once(() => {
              response.end(guard.end());
              finish("ai_call", { status });
            }),
          );
          reply.on("error", () => stop("provider_unreachable"));
        },
      );
      upstream.on("upgrade", (_, socket) => {
        socket.destroy();
        once(() => fail(new Error("provider_reply_refused")));
      });
      upstream.on("timeout", () => upstream.destroy());
      upstream.on("error", () =>
        once(() => fail(new Error("provider_unreachable"))),
      );
      response.on("close", () =>
        once(() => {
          upstream.destroy();
          finish("ai_call", { reason: "caller_left" });
        }),
      );
      let size = 0;
      request.on("data", (chunk: Buffer) => {
        size += chunk.length;
        if (size > MAX_BODY_BYTES)
          once(() => {
            upstream.destroy();
            fail(new Error("body_too_large"));
          });
      });
      request.pipe(upstream);
    })().catch(fail);
  };
}
