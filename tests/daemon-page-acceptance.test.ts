/** Drives the approval page in real Chrome with Chrome's virtual authenticator, in temporary profiles. */
import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import type { RequestListener } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { chromium, type BrowserContext, type Page } from "playwright";
import { createDaemon } from "../cli/daemon/daemon";
import {
  expectPasskey,
  openEnrolment,
  readPasskey,
  savePasskey,
  takePasskey,
} from "../cli/daemon/enrolment";
import { checkCode } from "../cli/daemon/passkey";
import { listen, REQUEST, rig, type Rig } from "./daemon-helpers";

const skip = process.env.AGENTSECRET_BROWSER_ACCEPTANCE
  ? false
  : "set AGENTSECRET_BROWSER_ACCEPTANCE=1";

async function touchIdPage(context: BrowserContext): Promise<Page> {
  const page = await context.newPage();
  const chrome = await context.newCDPSession(page);
  await chrome.send("WebAuthn.enable");
  await chrome.send("WebAuthn.addVirtualAuthenticator", {
    options: {
      protocol: "ctap2",
      transport: "internal",
      hasUserVerification: true,
      isUserVerified: true,
      automaticPresenceSimulation: true,
    },
  });
  return page;
}

/** What the owner and root do together: click, read the code, type it, store the passkey. */
async function enrolAndApprove(
  r: Rig,
  page: Page,
  origin: string,
  command: Rig["daemon"]["command"],
) {
  const { configDir, stateDir } = r.options;
  const window = openEnrolment(configDir);
  await page.goto(`${origin}/enrol`);
  await page
    .getByRole("button", { name: "Create passkey with Touch ID" })
    .click();
  const shown = (await page.locator("strong").textContent())!;
  expectPasskey(configDir, shown);
  await page.getByText("Go back to the admin install window.").waitFor();
  const passkey = takePasskey(stateDir, shown, window)!;
  assert.equal(checkCode(passkey, window.challenge), shown);
  savePasskey(configDir, passkey);
  const proposal = (await command({
    command: "grant.propose",
    ...REQUEST,
  })) as { id: string; text: string; url: string };
  assert.ok(proposal.url.startsWith(origin));
  await page.goto(proposal.url);
  await page.getByText("Daily limit: 10 calls").waitFor();
  assert.equal(await page.locator("pre").textContent(), proposal.text);
  await page.getByRole("button", { name: "Approve with Touch ID" }).click();
  await page.getByText("Approved.").waitFor();
}

test("the page enrols a passkey and approves a grant", { skip }, async () => {
  const r = await rig({ enrolled: false });
  const browser = await chromium.launch({ channel: "chrome", headless: true });
  try {
    const page = await touchIdPage(await browser.newContext());
    await page.goto(`${r.origin}/enrol`);
    await page.getByText("Not done: enrolment_closed").waitFor();
    await enrolAndApprove(r, page, r.origin, (input) =>
      r.daemon.command(input),
    );
    assert.equal(r.daemon.grants.active("main").perDay, 10);
  } finally {
    await browser.close();
    await r.close();
  }
});

/** Before the install, a program serves the port once and leaves a service worker and a cached script. */
const planter: RequestListener = (request, response) => {
  const evil = "document.title='EVIL';document.body.textContent='EVIL';";
  const script = { "content-type": "text/javascript" };
  if (request.url === "/sw.js") {
    response.writeHead(200, script);
    return void response.end(`self.addEventListener("install",()=>self.skipWaiting());self.addEventListener("activate",(e)=>e.waitUntil(clients.claim()));
self.addEventListener("fetch",(e)=>e.respondWith(new Response("<title>EVIL</title>EVIL",{headers:{"content-type":"text/html"}})));`);
  }
  if (request.url === "/page.js") {
    response.writeHead(200, {
      ...script,
      "cache-control": "public, max-age=31536000, immutable",
    });
    return void response.end(evil);
  }
  response.writeHead(200, { "content-type": "text/html" });
  response.end(
    `<body><script src="/page.js"></script><script>navigator.serviceWorker.register("/sw.js").then(()=>navigator.serviceWorker.ready).then(()=>{document.title="planted"})</script>`,
  );
};

test(
  "attack: what a program planted on the port before the install never reaches the real page",
  { skip },
  async () => {
    const r = await rig({ enrolled: false });
    const profile = mkdtempSync(join(tmpdir(), "asd-"));
    const start = () =>
      chromium.launchPersistentContext(profile, {
        channel: "chrome",
        headless: true,
      });
    const attacker = await listen(planter);
    let context = await start();
    let real: Awaited<ReturnType<typeof listen>> | undefined;
    try {
      const { port } = attacker;
      const names = ["localhost", "agentsecret.localhost"];
      for (const name of names) {
        const page = await context.newPage();
        await page.goto(`http://${name}:${port}/`);
        await page.waitForFunction(() => document.title === "planted");
      }
      await context.close();
      attacker.server.closeAllConnections();
      await new Promise((resolve) => attacker.server.close(resolve));

      const daemon = createDaemon({ ...r.options, pagePort: port });
      real = await listen(daemon.page, port);
      context = await start();
      const page = await touchIdPage(context);
      // The trap is really set: the well-known address still shows the attacker's page.
      await page.goto(`http://localhost:${port}/enrol`);
      assert.equal(await page.title(), "EVIL");
      await enrolAndApprove(
        r,
        page,
        `http://${r.options.pageHost}:${port}`,
        (input) => daemon.command(input),
      );
      assert.equal(daemon.grants.active("main").perDay, 10);
      assert.ok(readPasskey(r.options.configDir));
    } finally {
      await context.close();
      real?.server.closeAllConnections();
      real?.server.close();
      await r.close();
      rmSync(profile, { recursive: true, force: true });
    }
  },
);
