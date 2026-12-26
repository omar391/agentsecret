import assert from "node:assert/strict";
import { createServer, connect } from "node:net";
import { join } from "node:path";
import { once } from "node:events";
import { test } from "node:test";
import { savePasskey } from "../cli/daemon/enrolment";
import { SoftwarePasskey } from "./daemon-helpers";
import { fixture, value, token, echoed, ok } from "./worker-fixture";

for (const scenario of [
  "denied",
  "timeout",
  "redirect",
  "malformed",
  "partial",
  "wrong name",
  "errors",
  "server error",
]) {
  test("one attempt with no leaks after " + scenario, async (t) => {
    const w = await fixture(t);
    const receipt = w.start();
    const signed = await w.sign();
    w.state.put = async () => {
      if (scenario === "timeout") throw new Error(echoed);
      if (scenario === "partial") return ok({ name: "TARGET", text: value });
      if (scenario === "wrong name")
        return ok({ name: echoed, type: "secret_text" });
      if (scenario === "errors")
        return {
          status: 200,
          body: JSON.stringify({
            success: true,
            errors: [token],
            result: { name: "TARGET", type: "secret_text" },
          }),
        };
      return {
        status:
          scenario === "denied"
            ? 403
            : scenario === "redirect"
              ? 307
              : scenario === "malformed"
                ? 200
                : 503,
        body: echoed,
      };
    };
    const result = scenario === "denied" ? "write_denied" : "outcome_unknown";
    const reply = await w.post(signed);
    assert.deepEqual(reply, { result });
    assert.equal(await receipt, result);
    assert.deepEqual(await w.post(signed), { error: "request_unknown" });
    assert.equal(w.writes().length, 1);
    w.clean(reply);
  });
}

for (const change of ["cancel", "expiry", "passkey", "race", "config"]) {
  test(
    "hold the Worker lock and recheck after the last wait: " + change,
    async (t) => {
      const w = await fixture(t);
      const receipt = w.start();
      const proof = await w.sign();
      const entered = Promise.withResolvers<void>();
      const proceed = Promise.withResolvers<void>();
      w.state.onRead = async () => {
        entered.resolve();
        await proceed.promise;
      };
      const first = w.post(proof);
      await entered.promise;
      assert.equal(await w.start(), "worker_busy");
      assert.deepEqual(await w.post(proof), { result: "request_unknown" });
      if (change === "cancel") await w.post({ cancel: true });
      if (change === "expiry") w.r.clock.tick = w.r.clock.value + 300000;
      if (change === "passkey")
        savePasskey(w.r.options.configDir, new SoftwarePasskey().record);
      if (change === "config") w.target.worker = "other";
      proceed.resolve();
      await first;
      assert.equal((await receipt) === "stored", change === "race");
      assert.equal(w.writes().length, change === "race" ? 1 : 0);
    },
  );
}

test("restart discards pending approval and repeated ticket cannot replay it", async (t) => {
  const w = await fixture(t);
  void w.start();
  const signed = await w.sign();
  w.r.restart();
  assert.deepEqual(await w.post(signed), { error: "request_unknown" });
  const receipt = w.start();
  await w.view();
  await w.post(signed);
  assert.equal(await receipt, "deposit_invalid");
  assert.equal(w.writes().length, 0);
});

test("a disconnected control socket cancels the waiting page", async (t) => {
  const w = await fixture(t);
  const socket = join(w.r.folder, "control");
  const server = createServer(w.r.daemon.control);
  t.after(() => server.close());
  server.listen(socket);
  await once(server, "listening");
  const peer = once(server, "connection");
  const client = connect(socket);
  client.write(JSON.stringify(w.request) + "\n");
  const [channel] = await peer;
  const close = once(channel, "close");
  await once(channel, "data");
  const signed = await w.sign();
  client.destroy();
  await close;
  assert.deepEqual(await w.post(signed), { error: "request_unknown" });
  assert.equal(w.writes().length, 0);
});

test("once sent, cancellation cannot undo a PUT or release the lock", async (t) => {
  const w = await fixture(t);
  const entered = Promise.withResolvers<void>();
  const proceed = Promise.withResolvers<void>();
  w.state.put = async () => {
    entered.resolve();
    await proceed.promise;
    return ok({ type: "secret_text", name: "TARGET" });
  };
  const receipt = w.start();
  const proof = await w.sign();
  const page = w.post(proof);
  await entered.promise;
  assert.deepEqual(await w.post({ cancel: true }), {
    result: "outcome_unknown",
  });
  assert.equal(await w.start(), "worker_busy");
  assert.deepEqual(await w.post(proof), { result: "request_unknown" });
  proceed.resolve();
  assert.equal(await receipt, "stored");
  assert.deepEqual(await page, { result: "stored" });
  assert.equal(w.writes().length, 1);
});

test("CLI waits for the page and reports cancellation without printing a value", async (t) => {
  const w = await fixture(t);
  const socket = join(w.r.folder, "control");
  const server = createServer(w.r.daemon.control);
  t.after(() => server.close());
  server.listen(socket);
  await once(server, "listening");
  const link = Promise.withResolvers<string>();
  const output: string[] = [];
  t.mock.method(console, "error", (line: string) => link.resolve(line));
  t.mock.method(console, "log", (line: string) => output.push(line));
  const { deposit } = await import("../cli/daemon/client");
  const { send } = await import("./daemon-helpers");
  const cli = deposit(
    [
      "--worker",
      w.target.worker,
      "--binding",
      w.target.binding,
      "--source",
      w.data.id,
      "--mode",
      "live",
    ],
    socket,
  );
  const address = new URL((await link.promise).split(" ").at(-1)!);
  assert.equal(address.origin, w.r.origin);
  const path = "/api" + address.pathname;
  let ready = false;
  for (let i = 0; i < 10 && !ready; i++)
    ready = (await w.get(path)).status === 200;
  assert.equal(ready, true);
  assert.deepEqual(output, []);
  await send(w.r.pagePort, path, {
    headers: { host: address.host, origin: address.origin },
    body: JSON.stringify({ cancel: true }),
  });
  await assert.rejects(cli, /cancelled/);
  assert.deepEqual(output, []);
  assert.equal(w.writes().length, 0);
});
