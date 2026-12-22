// Browser + CLI end to end: GitHub sign-in, device approval in Chromium, then the packaged CLI's
// signed-in commands. Runs on a real Node server; GitHub and upstream hosts are stubbed.
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { createServer } from "node:net";
import { test } from "node:test";
import { chromium } from "playwright";
import { startNodeServer } from "../../src/server/index";

const cli = fileURLToPath(new URL("../../dist/cli.mjs", import.meta.url));
const shim = new URL("./keychain-shim.mjs", import.meta.url).href;

test("browser device approval signs the packaged CLI in, and a wrong tenant is refused", async (t) => {
  const dir = await mkdtemp(join(tmpdir(), "agentsecret-e2e-"));
  const config = join(dir, "cli");
  await import("node:fs/promises").then((fs) =>
    fs.mkdir(config, { mode: 0o700 }),
  );
  const port = await new Promise<number>((resolve) => {
    const probe = createServer().listen(0, "127.0.0.1", () => {
      const { port: free } = probe.address() as { port: number };
      probe.close(() => resolve(free));
    });
  });
  const origin = "http://127.0.0.1:" + port;
  const handle = await startNodeServer({
    publicOrigin: origin,
    dataDir: join(dir, "data"),
    port,
    env: { GITHUB_OAUTH_CLIENT_ID: "id", GITHUB_OAUTH_CLIENT_SECRET: "secret" },
  });
  const realFetch = globalThis.fetch;
  globalThis.fetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
    const url =
      typeof input === "string"
        ? input
        : input instanceof URL
          ? input.href
          : input.url;
    if (url === "https://github.com/login/oauth/access_token")
      return Response.json({ access_token: "gho_test" });
    if (url === "https://api.github.com/user")
      return Response.json({
        id: 424242,
        login: "octocat",
        name: "Octo Cat",
        avatar_url: "https://avatars.githubusercontent.com/u/1",
      });
    if (url === "https://api.github.com/user/emails")
      return Response.json([
        { email: "octo@example.com", primary: true, verified: true },
      ]);
    return realFetch(input, init);
  }) as typeof fetch;
  const browser = await chromium.launch();
  t.after(async () => {
    globalThis.fetch = realFetch;
    await browser.close();
    await handle.close();
    await rm(dir, { recursive: true, force: true });
  });
  const context = await browser.newContext();
  const page = await context.newPage();
  // Start GitHub sign-in with the browser's cookie jar, then follow the provider redirect by hand.
  const start = await context.request.get(origin + "/auth/github", {
    maxRedirects: 0,
  });
  assert.equal(start.status(), 302);
  const state = new URL(start.headers()["location"]).searchParams.get("state")!;
  await page.goto(
    `${origin}/auth/github/callback?code=fake&state=${encodeURIComponent(state)}`,
  );
  await page.waitForURL("**/?view=dashboard*");
  const me = await (await page.request.get(origin + "/api/auth/me")).json();
  const tenant: string = me.user.id;
  assert.match(tenant, /^[A-Za-z0-9_-]{1,80}$/);

  // Async on purpose: the server lives in this process, so a blocking spawn would starve it.
  const run = (args: string[]) =>
    new Promise<{ status: number | null; stdout: string; stderr: string }>(
      (resolve) => {
        const child = spawn(
          process.execPath,
          ["--import", shim, cli, ...args],
          {
            env: { ...process.env, AGENTSECRET_CONFIG_DIR: config },
          },
        );
        let stdout = "";
        let stderr = "";
        child.stdout.on("data", (chunk) => (stdout += chunk));
        child.stderr.on("data", (chunk) => (stderr += chunk));
        child.on("exit", (status) => resolve({ status, stdout, stderr }));
      },
    );
  const login = (tenantId: string) => {
    const child = spawn(
      process.execPath,
      [
        "--import",
        shim,
        cli,
        "login",
        "--server",
        origin,
        "--device",
        "--tenant",
        tenantId,
      ],
      { env: { ...process.env, AGENTSECRET_CONFIG_DIR: config } },
    );
    let out = "";
    child.stdout.on("data", (chunk) => (out += chunk));
    child.stderr.on("data", (chunk) => (out += chunk));
    const url = new Promise<string>((resolve, reject) => {
      const timer = setTimeout(
        () => reject(new Error("no verification URL: " + out.slice(0, 300))),
        15000,
      );
      const check = () => {
        const match = /Open (\S+)/.exec(out);
        if (match) {
          clearTimeout(timer);
          resolve(match[1].replaceAll("&amp;", "&"));
        }
      };
      child.stdout.on("data", check);
      child.stderr.on("data", check);
    });
    const exit = new Promise<number | null>((resolve) =>
      child.on("exit", resolve),
    );
    return { url, exit, kill: () => child.kill(), output: () => out };
  };

  // A device code created for another tenant cannot be reviewed from this account; the page names the right --tenant.
  const wrong = login("default");
  await page.goto(await wrong.url);
  assert.match(await page.content(), /Wrong account for this device code/);
  wrong.kill();

  // The matching tenant shows the review form; approving signs the CLI in.
  const right = login(tenant);
  await page.goto(await right.url);
  await page.getByRole("button", { name: "Approve selected access" }).click();
  assert.equal(await right.exit, 0, right.output());

  const status = await run(["status", "--remote"]);
  assert.equal(status.status, 0, status.stdout + status.stderr);
  assert.match(status.stdout, /authenticated/);
  const refused = await run([
    "request",
    "--alias",
    "CLOUDFLARE_API",
    "--url",
    "https://example.org/",
    "--status-only",
  ]);
  assert.notEqual(refused.status, 0);
  assert.doesNotMatch(refused.stdout + refused.stderr, /gho_test/);
});
