/** One pre-existing script, at the version approved for this request. No redirects or retries. */
import { request } from "node:https";
import type { SecretClasses } from "./classes";

interface Target {
  account: string;
  worker: string;
  tokenId: string;
  tokenRevision: string;
  scope: "single-worker-editor";
}

export interface WorkerDeploy extends Target {
  environment: "production" | "isolated-test";
}

export interface WorkerDeposit extends Target {
  binding: string;
  secretId?: string;
}

const name = (s: unknown) =>
  typeof s === "string" && /^[A-Za-z_][A-Za-z0-9_]{0,127}$/.test(s);

/** Root attests the scope of this exact Bitwarden record at enrollment. */
export function reserve(
  deposit: WorkerDeposit | undefined,
  deploy: WorkerDeploy | undefined,
  classes: SecretClasses,
) {
  if (deposit !== undefined) {
    const { binding, secretId, ...target } = deposit;
    if (!name(binding) || target.tokenId === secretId)
      throw new Error("worker_config_invalid");
    reserveToken(target, classes);
    if (secretId !== undefined) classes.claim(secretId, "deposit");
  }
  if (deploy !== undefined) {
    const { environment, ...target } = deploy;
    if (
      (environment !== "production" && environment !== "isolated-test") ||
      (deposit &&
        (target.account !== deposit.account ||
          target.worker !== deposit.worker ||
          target.tokenId !== deposit.tokenId ||
          target.tokenRevision !== deposit.tokenRevision))
    )
      throw new Error("worker_config_invalid");
    reserveToken(target, classes);
  }
}

function reserveToken(target: Target, classes: SecretClasses) {
  const { account, worker, tokenId, tokenRevision, scope, ...extra } = target;
  if (
    Object.keys(extra).length ||
    typeof account !== "string" ||
    !/^[a-f0-9]{32}$/.test(account) ||
    typeof worker !== "string" ||
    !/^[a-z0-9_][a-z0-9_-]{0,62}$/.test(worker) ||
    scope !== "single-worker-editor" ||
    typeof tokenRevision !== "string" ||
    !Number.isFinite(Date.parse(tokenRevision))
  )
    throw new Error("worker_config_invalid");
  classes.claim(tokenId, "cloudflare");
}

export type WorkerTransport = (
  url: string,
  init: {
    method: "GET" | "PUT" | "POST";
    headers: Record<string, string>;
    body?: string;
  },
) => Promise<{ status: number; body: string }>;

const send: WorkerTransport = (url, { method, headers, body }) =>
  new Promise((resolve, reject) => {
    // Dedicated connection. Never replay a write, even on a stale socket or HTTP 421.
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

export const uuid = (id: unknown): id is string =>
  typeof id === "string" &&
  /^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/.test(id);

function serving(deployment: any) {
  const live = deployment?.versions;
  const version = live?.[0]?.version_id;
  if (
    !Array.isArray(live) ||
    live.length !== 1 ||
    live[0].percentage !== 100 ||
    !uuid(version)
  )
    throw new Error("worker_changed");
  return version;
}

function checkedRuntime(runtime: any) {
  const date = runtime?.compatibility_date;
  if (
    typeof date !== "string" ||
    !/^\d{4}-\d{2}-\d{2}$/.test(date) ||
    new Date(date).toISOString().slice(0, 10) !== date ||
    Object.keys(runtime).length !== 1
  )
    throw new Error("runtime_refused");
  return { compatibility_date: date };
}

export function workerApi(
  target: WorkerDeposit | WorkerDeploy,
  token: string,
  transport = send,
) {
  const { account, worker } = target;
  const binding = "binding" in target ? target.binding : undefined;
  const base = `https://api.cloudflare.com/client/v4/accounts/${account}/workers/scripts/${worker}`;
  const headers = { Authorization: "Bearer " + token };

  async function call(path: string, body?: string, type = "application/json") {
    const result = await transport(
      base + path,
      body === undefined
        ? { method: "GET", headers }
        : {
            method: "POST",
            headers: { ...headers, "Content-Type": type },
            body,
          },
    );
    if (result.status !== 200) throw new Error("worker_unreadable");
    const reply = JSON.parse(result.body);
    if (
      !confirmed(reply) ||
      (path === "/secrets" && reply.result_info !== undefined)
    )
      throw new Error("worker_unreadable");
    return reply.result;
  }

  async function current() {
    const list = (await call("/deployments")).deployments;
    if (!Array.isArray(list)) throw new Error("worker_changed");
    return serving(list[0]);
  }

  async function latest(version: string) {
    const items = (await call("/versions")).items;
    if (!Array.isArray(items) || items[0]?.id !== version)
      throw new Error("worker_changed");
  }

  function snapshot(detail: any, version: string) {
    const actual = detail.resources?.bindings;
    if (detail.id !== version || !Array.isArray(actual))
      throw new Error("bindings_refused");
    const seen = new Set<string>();
    for (const b of actual) {
      if (
        !name(b?.name) ||
        !name(b.type) ||
        seen.has(b.name) ||
        (b.name === binding && b.type !== "secret_text")
      )
        throw new Error("bindings_refused");
      seen.add(b.name);
    }
    actual.sort((a, b) => (a.name < b.name ? -1 : 1));
    const state =
      "environment" in target
        ? {
            bindings: actual,
            script_runtime: checkedRuntime(detail.resources.script_runtime),
          }
        : actual;
    // Ignore object key order at every depth, preserving nested array order.
    const canonical = JSON.stringify(state, (_, value) =>
      value && typeof value === "object" && !Array.isArray(value)
        ? Object.fromEntries(
            Object.keys(value)
              .sort()
              .map((k) => [k, value[k]]),
          )
        : value,
    );
    return {
      version,
      bindings: actual.map(({ name, type }) => ({ name, type })),
      canonical,
    };
  }

  async function inspect(check: () => void) {
    const version = await current();
    check();
    await latest(version);
    check();
    const live = snapshot(await call("/versions/" + version), version);
    if ("environment" in target) {
      check();
      const secrets = await call("/secrets");
      const names = live.bindings
        .filter((b) => b.type === "secret_text")
        .map((b) => b.name);
      if (
        !Array.isArray(secrets) ||
        secrets.some((b) => b?.type !== "secret_text" || !name(b.name)) ||
        JSON.stringify(secrets.map((b) => b.name).sort()) !==
          JSON.stringify(names)
      )
        throw new Error("bindings_refused");
    }
    return live;
  }

  async function deploy(
    live: ReturnType<typeof snapshot>,
    upload: { body: string; type: string },
    check: () => void,
  ) {
    // Any error after consumption is outcome_unknown, even if only staging succeeded.
    const staged = await call("/versions", upload.body, upload.type);
    const id = staged?.id;
    if (
      !uuid(id) ||
      id === live.version ||
      id === token ||
      snapshot(staged, id).canonical !== live.canonical
    )
      throw new Error("upload_unconfirmed");
    check();
    await latest(id);
    check();
    if ((await current()) !== live.version) throw new Error("worker_changed");
    check();
    const deployed = await call(
      "/deployments",
      JSON.stringify({
        strategy: "percentage",
        versions: [{ version_id: id, percentage: 100 }],
      }),
    );
    if (
      !uuid(deployed?.id) ||
      deployed.strategy !== "percentage" ||
      serving(deployed) !== id
    )
      throw new Error("deployment_unconfirmed");
    return { result: "deployed", versionId: id };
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
  return { inspect, put, deploy };
}
