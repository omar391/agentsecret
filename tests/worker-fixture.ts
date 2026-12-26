/** No provider traffic leaves this process. Only the local approval server listens. */
import assert from "node:assert/strict";
import { createHash, randomBytes } from "node:crypto";
import { readFileSync, readdirSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import type { TestContext } from "node:test";
import type { WorkerDeposit, WorkerTransport } from "../cli/daemon/worker";
// @ts-expect-error plain JavaScript fixture
import { ACCESS_TOKEN, fakeBitwarden } from "./bitwarden-fake.mjs";
import { rig, SECRET_ID, OTHER_SECRET_ID, send } from "./daemon-helpers";

export const token = "synthetic-worker-bearer";
export const value = "synthetic-deposit-é";
export const echoed = "synthetic-upstream-error";
export const version = "11111111-1111-4111-8111-111111111111";
const type = "secret_text";
export const ok = (result: unknown, result_info?: unknown) => ({
  status: 200,
  body: JSON.stringify({ success: true, errors: [], result, result_info }),
});

export async function fixture(t: TestContext, route = "deposit") {
  const r = await rig();
  t.after(() => r.close());
  const fake = fakeBitwarden({ secretId: SECRET_ID, names: ["test"] });
  const data = fake.seed("test source", value);
  const auth = fake.seed("worker editor", token);
  auth.id = OTHER_SECRET_ID;
  writeFileSync(join(r.options.configDir, "bws-token"), ACCESS_TOKEN);
  const target: WorkerDeposit = {
    account: "a".repeat(32),
    worker: "test-worker",
    binding: "TARGET",
    scope: "single-worker-editor",
    tokenId: auth.id,
    tokenRevision: auth.revisionDate,
    secretId: SECRET_ID,
  };
  const base =
    "https://api.cloudflare.com/client/v4/accounts/" +
    target.account +
    "/workers/scripts/test-worker";
  const state = {
    bindings: [{ type, name: "OLD" }] as unknown,
    runtime: undefined as unknown,
    latest: version,
    live: version,
    percent: 100,
    status: 200,
    secrets: [] as unknown,
    secretPage: undefined as unknown,
    post: async (_path: string) => ok(null),
    put: async () => ok({ name: "TARGET", type, text: value }),
    onRead: async () => {},
  };
  const calls: Parameters<WorkerTransport>[] = [];
  const writes = () => calls.filter(([, init]) => init.method === "PUT");
  r.options.workerTransport = async (url, init) => {
    calls.push([url, init]);
    if (init.method === "PUT") return state.put();
    if (init.method === "POST") return state.post(url.slice(base.length));
    if (state.status !== 200) return { status: state.status, body: echoed };
    if (url === base + "/secrets") return ok(state.secrets, state.secretPage);
    if (url === base + "/deployments")
      return ok({
        deployments: [
          { versions: [{ version_id: state.live, percentage: state.percent }] },
        ],
      });
    if (url === base + "/versions")
      return ok({ items: [{ id: state.latest }] });
    if (url === base + "/versions/" + state.live) {
      await state.onRead();
      return ok({
        id: state.live,
        resources: { bindings: state.bindings, script_runtime: state.runtime },
      });
    }
    throw new Error(echoed);
  };
  r.options.fetch = fake.fetch;
  r.options.peerUid = () => r.options.ownerUid;
  r.options.workerDeposit = () => target;
  r.restart();
  const ticket = randomBytes(16).toString("hex");
  const path = "/" + route + "/" + ticket;
  const headers = { host: new URL(r.origin).host, origin: r.origin };
  const get = (url: string) =>
    send(r.pagePort, url, { method: "GET", headers });
  const view = async () => JSON.parse((await get("/api" + path)).body);
  const post = async (input: unknown) =>
    JSON.parse(
      (
        await send(r.pagePort, "/api" + path, {
          headers,
          body: JSON.stringify(input),
        })
      ).body,
    );
  const request = {
    command: "worker.deposit",
    ticket,
    mode: "live",
    worker: target.worker,
    binding: target.binding,
    source: SECRET_ID,
  };
  const start = (change = {}) => r.daemon.command({ ...request, ...change });
  async function sign(entry?: string) {
    const page = await view();
    assert.ok(page.challenge, JSON.stringify(page));
    const challenge = createHash("sha256")
      .update(page.challenge + "\0" + (entry ?? ""))
      .digest("base64url");
    return {
      ...r.passkey.sign(
        { id: ticket, text: page.text },
        { origin: r.origin, challenge },
      ),
      value: entry,
    };
  }
  function clean(...replies: unknown[]) {
    const files = [r.options.stateDir, r.options.clientDir].flatMap((dir) =>
      readdirSync(dir).map((file) => readFileSync(join(dir, file), "utf8")),
    );
    for (const forbidden of [
      value,
      token,
      echoed,
      ACCESS_TOKEN,
      "Bearer ",
      target.account,
      "test source",
    ])
      assert.equal(
        JSON.stringify([...files, ...replies]).includes(forbidden),
        false,
      );
    assert.deepEqual(r.daemon.grants.list(), []);
  }
  return {
    r,
    target,
    fake,
    auth,
    data,
    base,
    state,
    calls,
    writes,
    path,
    get,
    view,
    post,
    start,
    sign,
    clean,
    request,
  };
}
