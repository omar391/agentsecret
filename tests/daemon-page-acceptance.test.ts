/** Drives the approval page in real Chrome with Chrome's virtual authenticator, in a temporary profile. */
import assert from "node:assert/strict";
import { test } from "node:test";
import { chromium } from "playwright";
import { checkCode } from "../cli/daemon/passkey";
import {
  openEnrolment,
  pickCandidate,
  savePasskey,
} from "../cli/daemon/enrolment";
import { REQUEST, rig } from "./daemon-helpers";

test(
  "the page enrols a passkey and approves a grant",
  {
    skip: process.env.AGENTSECRET_BROWSER_ACCEPTANCE
      ? false
      : "set AGENTSECRET_BROWSER_ACCEPTANCE=1",
  },
  async () => {
    const r = await rig({ enrolled: false });
    const browser = await chromium.launch({
      channel: "chrome",
      headless: true,
    });
    try {
      const page = await (await browser.newContext()).newPage();
      const chrome = await page.context().newCDPSession(page);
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
      await page.goto(`${r.origin}/enrol`);
      await page.getByText("Not done: enrolment_closed").waitFor();
      openEnrolment(r.options.configDir);
      await page.reload();
      await page
        .getByRole("button", { name: "Create passkey with Touch ID" })
        .click();
      const shown = (await page.locator("strong").textContent())!;
      const passkey = pickCandidate(r.options.stateDir, shown);
      assert.equal(checkCode(passkey), shown);
      savePasskey(r.options.configDir, passkey);
      const proposal = (await r.daemon.command({
        command: "grant.propose",
        ...REQUEST,
      })) as { id: string; text: string; url: string };
      await page.goto(proposal.url);
      await page.getByText("Daily limit: 10 calls").waitFor();
      assert.equal(await page.locator("pre").textContent(), proposal.text);
      await page.getByRole("button", { name: "Approve with Touch ID" }).click();
      await page.getByText("Approved.").waitFor();
      assert.equal(r.daemon.grants.active("main").perDay, 10);
    } finally {
      await browser.close();
      await r.close();
    }
  },
);
