/** One pre-existing script, at one reviewed version. No redirects or automatic retries. */
import { request } from "node:https";
import type { SecretClasses } from "./classes";

export interface WorkerDeposit {
  account: string;
  worker: string;
  version: string;
  binding: string;
  /** Exact list of existing secret_text names. No other binding kinds accepted. */
  bindings: string[];
  tokenId: string;
  tokenRevision: string;
  scope: "single-worker-editor";
  secretId?: string;
}

const name = (s: unknown) =>
  typeof s === "string" && /^[A-Za-z_][A-Za-z0-9_]{0,127}$/.test(s);

/** Root attests the scope of this exact Bitwarden record at enrollment. */
export function reserve(target: WorkerDeposit, classes: SecretClasses) {
  const {
    account,
    worker,
    version,
    binding,
    bindings,
    tokenId,
    tokenRevision,
    scope,
    secretId,
    ...extra
  } = target;
  if (
    Object.keys(extra).length ||
    typeof account !== "string" ||
    !/^[a-f0-9]{32}$/.test(account) ||
    typeof worker !== "string" ||
    !/^[a-z0-9_][a-z0-9_-]{0,62}$/.test(worker) ||
    typeof version !== "string" ||
    !/^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/.test(version) ||
    !name(binding) ||
    !Array.isArray(bindings) ||
    bindings.length > 32 ||
    !bindings.every(name) ||
    new Set(bindings).size !== bindings.length ||
    scope !== "single-worker-editor" ||
    typeof tokenRevision !== "string" ||
    !Number.isFinite(Date.parse(tokenRevision)) ||
    tokenId === secretId
  )
    throw new Error("worker_config_invalid");
  classes.claim(tokenId, "cloudflare");
  if (secretId !== undefined) classes.claim(secretId, "deposit");
}

export type WorkerTransport = (
  url: string,
  init: {
    method: "GET" | "PUT";
    headers: Record<string, string>;
    body?: string;
  },
) => Promise<{ status: number; body: string }>;

const send: WorkerTransport = (url, { method, headers, body }) =>
  new Promise((resolve, reject) => {
    // Dedicated connection. Never replay a PUT, even on a stale socket or HTTP 421.
    const req = request(
      url,
      { method, headers, agent: false, signal: AbortSignal.timeout(15_000) },
      (res) => {
        const chunks: Buffer[] = [];
        let size = 0;
        res.on("error", reject);
        res.on("data", (chunk: Buffer) => {
          size += chunk.length;
          if (size > 512 * 1024) res.destroy(new Error("reply_too_large"));
          else chunks.push(chunk);
        });
        res.on("end", () =>
          resolve({
            status: res.statusCode!,
            body: Buffer.concat(chunks).toString(),
          }),
        );
      },
    );
    req.on("error", reject);
    req.end(body);
  });

function confirmed(reply: any) {
  return (
    reply?.success === true &&
    Array.isArray(reply.errors) &&
    !reply.errors.length
  );
}

export function workerApi(
  target: WorkerDeposit,
  token: string,
  transport = send,
) {
  const { account, worker, version, binding, bindings } = target;
  const base = `https://api.cloudflare.com/client/v4/accounts/${account}/workers/scripts/${worker}`;
  const headers = { Authorization: "Bearer " + token };

  async function get(path: string) {
    const result = await transport(base + path, { method: "GET", headers });
    if (result.status !== 200) throw new Error("worker_unreadable");
    const reply = JSON.parse(result.body);
    if (!confirmed(reply)) throw new Error("worker_unreadable");
    return reply.result;
  }

  async function inspect(check: () => void) {
    const current = (await get("/deployments")).deployments;
    const live = current?.[0]?.versions;
    if (
      !Array.isArray(current) ||
      !Array.isArray(live) ||
      live.length !== 1 ||
      live[0].percentage !== 100 ||
      live[0].version_id !== version
    )
      throw new Error("worker_changed");
    check();
    const latest = (await get("/versions")).items;
    if (!Array.isArray(latest) || latest[0]?.id !== version)
      throw new Error("worker_changed");
    check();
    const detail = await get("/versions/" + version);
    const actual = detail.resources?.bindings;
    const expected = new Set(bindings);
    if (
      detail.id !== version ||
      !Array.isArray(actual) ||
      actual.some(
        (b) =>
          b?.type !== "secret_text" ||
          !expected.delete(b.name) ||
          Object.keys(b).length !== 2,
      ) ||
      expected.size
    )
      throw new Error("bindings_refused");
  }

  async function put(text: string) {
    try {
      const result = await transport(base + "/secrets", {
        method: "PUT",
        headers: { ...headers, "Content-Type": "application/json" },
        body: JSON.stringify({ name: binding, type: "secret_text", text }),
      });
      if ([401, 403].includes(result.status)) return "write_denied";
      if (result.status === 200) {
        const reply = JSON.parse(result.body);
        if (
          confirmed(reply) &&
          reply.result?.name === binding &&
          reply.result.type === "secret_text"
        )
          return "stored";
      }
    } catch {
      // A lost response does not mean the write failed.
    }
    return "outcome_unknown";
  }
  return { inspect, put };
}
