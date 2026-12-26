/** The approval page: shows the exact text, asks for the passkey, and reports the result. */
import type { RequestListener } from "node:http";
import { enrolmentWindow, offerPasskey } from "./enrolment";
import type { PendingEntries } from "./entry";
import type { GrantBook } from "./grants";
import type { AuditLog } from "./ledger";
import { challengeFor, verifyCreation, type Passkey } from "./passkey";

const MAX_BODY_BYTES = 64 * 1024;

const PAGE = `<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width">
<title>AgentSecret approval</title>
<style>:root{color-scheme:light dark}body{font:16px/1.5 system-ui;max-width:42rem;margin:3rem auto;padding:0 1rem}
pre{background:#8882;padding:1rem;white-space:pre-wrap;overflow-wrap:anywhere}button{font:inherit;padding:.6rem 1rem}strong{font-size:1.6rem;letter-spacing:.05em}</style>
<h1 id="title">AgentSecret</h1><p id="help"></p><pre id="text" hidden></pre>
<label id="entry" hidden>New secret <input id="value" type="password" autocomplete="off" maxlength="8192"></label>
<button id="go" hidden></button> <button id="cancel" hidden>Cancel</button><p id="say" role="status"></p><script src="/page.js"></script></html>`;

const SCRIPT = `"use strict";
const $ = (id) => document.getElementById(id);
const encode = (data) => btoa(String.fromCharCode(...new Uint8Array(data))).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
const decode = (text) => Uint8Array.from(atob(text.replaceAll("-", "+").replaceAll("_", "/")), (c) => c.charCodeAt(0));
const api = "/api" + location.pathname;
const call = async (body) => {
  const reply = await (await fetch(api, body && { redirect: "error", method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) })).json();
  if (reply.error) throw new Error(reply.error);
  return reply;
};
const enrol = async (view) => {
  const made = await navigator.credentials.create({ publicKey: {
    challenge: decode(view.challenge), rp: { id: location.hostname, name: "AgentSecret on this Mac" },
    user: { id: crypto.getRandomValues(new Uint8Array(16)), name: "agentsecret", displayName: "AgentSecret on this Mac" },
    pubKeyCredParams: [{ type: "public-key", alg: -7 }], attestation: "none",
    authenticatorSelection: { authenticatorAttachment: "platform", residentKey: "preferred", userVerification: "required" } } });
  const offer = { credentialId: made.id, clientDataJSON: encode(made.response.clientDataJSON), publicKey: encode(made.response.getPublicKey()) };
  const { checkCode } = await call(offer);
  $("say").textContent = "Type this code into the admin install window: ";
  $("say").append(Object.assign(document.createElement("strong"), { textContent: checkCode }), document.createElement("br"), "Keep this page open until it says the passkey is stored.");
  while (!(await call(offer)).stored) await new Promise((done) => setTimeout(done, 1000));
  $("say").textContent = "The passkey is stored. Go back to the admin install window.";
};
const adding = location.pathname.startsWith("/add/");
const deploying = location.pathname.startsWith("/deploy/");
const entry = adding || deploying || location.pathname.startsWith("/deposit/");
const approve = async (view) => {
  let challenge = decode(view.challenge);
  const extra = {};
  if (entry) {
    if ($("text").textContent !== view.text) throw new Error("text_changed");
    if (view.enter) {
      extra.value = $("value").value;
      $("value").value = "";
      $("entry").hidden = true;
    }
    challenge = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(view.challenge + "\\0" + (extra.value || "")));
  }
  const signed = await navigator.credentials.get({ publicKey: { challenge, rpId: location.hostname, userVerification: "required",
    allowCredentials: [{ type: "public-key", id: decode(view.credentialId), transports: ["internal"] }] } });
  if (entry && $("cancel").hidden) return;
  const receipt = await call({ ...extra, text: view.text, credentialId: signed.id, authenticatorData: encode(signed.response.authenticatorData),
    clientDataJSON: encode(signed.response.clientDataJSON), signature: encode(signed.response.signature) });
  $("say").textContent = entry ? receipt.result : "Approved. You can close this page.";
  if (adding && receipt.result === "stored") {
    if (receipt.grantId) location.replace("/grant/" + receipt.grantId);
    else $("say").textContent = "Stored. No grant was prepared. Use daemon grant with the ID from Bitwarden.";
  }
};
const fail = (error) => { $("say").textContent = "Not done: " + error.message; };
call().then((view) => {
  const enrolling = location.pathname === "/enrol";
  $("title").textContent = enrolling ? "Create the approval passkey" : adding ? "Store this new key?" : deploying ? "Deploy this Worker?" : entry ? "Approve this live deposit?" : "Approve this grant?";
  $("help").textContent = enrolling ? "Do this only while you run the AgentSecret admin install yourself, and only if the address above is the one that window printed." : "Read every line. Approve only if you asked for this.";
  if (view.text) { $("text").textContent = view.text; $("text").hidden = false; }
  const button = $("go");
  const clearEntry = () => {
    button.hidden = $("cancel").hidden = $("entry").hidden = true;
    $("value").value = "";
  };
  const cancel = async () => {
    clearEntry();
    const receipt = await call({cancel:true});
    $("say").textContent = receipt.result;
  };
  if (entry) {
    setTimeout(() => {
      if (button.disabled || button.hidden) return;
      clearEntry();
      $("say").textContent = "request_expired";
    }, view.expires - Date.now());
    $("entry").hidden = !view.enter;
    $("cancel").hidden = false;
    $("cancel").onclick = () => cancel().catch(fail);
  }
  button.textContent = enrolling ? "Create passkey with Touch ID" : "Approve with Touch ID";
  button.hidden = false;
  button.onclick = async () => {
    // Check before Touch ID. A refused submission would end the whole request.
    const typed = $("value").value.trim();
    if (view.enter && (adding ? !/^[\\x21-\\x7e]{8,}$/.test(typed) : !typed)) {
      $("say").textContent = !typed ? "Enter the secret in the box first." : "This does not look like a whole key. It needs at least 8 characters and no spaces.";
      return;
    }
    $("say").textContent = "";
    button.disabled = true;
    try {
      await (enrolling ? enrol(view) : approve(view));
      button.hidden = $("cancel").hidden = true;
    } catch (error) {
      if (entry) {
        await cancel().catch(() => { $("say").textContent = "Check provider state before asking again."; });
      } else { fail(error); button.disabled = false; }
    }
  };
}).catch(fail);`;

const HEADERS = {
  "content-security-policy":
    "default-src 'none'; script-src 'self'; style-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
  "cache-control": "no-store",
  connection: "close",
  "referrer-policy": "no-referrer",
  "x-content-type-options": "nosniff",
  "cross-origin-opener-policy": "same-origin",
  "cross-origin-resource-policy": "same-origin",
};

export function createPage(options: {
  origin: string;
  configDir: string;
  stateDir: string;
  grants: GrantBook;
  entries: PendingEntries;
  audit: AuditLog;
  passkey: () => Passkey | null;
  now: () => number;
}): RequestListener {
  const { origin, configDir, stateDir, grants, audit, passkey, now } = options;
  const host = new URL(origin).host;
  return async (request, response) => {
    const send = (status: number, type: string, body: string) => {
      response.writeHead(status, {
        ...HEADERS,
        "content-type": `${type}; charset=utf-8`,
      });
      response.end(body);
    };
    const json = (status: number, value: unknown) =>
      send(status, "application/json", JSON.stringify(value));
    const { method, url = "" } = request;
    if (request.headers.host !== host)
      return json(403, { error: "host_refused" });
    const grantId = /^\/api\/grant\/([0-9a-f]{32})$/.exec(url)?.[1];
    const ticket = /^\/api\/(add|deposit|deploy)\/([0-9a-f]{32})$/.exec(url);
    let entry: ReturnType<PendingEntries["once"]> | undefined;
    let grantName: string | undefined;
    try {
      if (method === "GET") {
        if (ticket)
          return json(
            200,
            await options.entries.once(ticket[1]!, ticket[2]!).view(),
          );
        if (
          url === "/enrol" ||
          /^\/(?:grant|add|deposit|deploy)\/[0-9a-f]{32}$/.test(url)
        )
          return send(200, "text/html", PAGE);
        if (url === "/page.js") return send(200, "text/javascript", SCRIPT);
        if (url === "/api/enrol")
          return json(200, {
            challenge: enrolmentWindow(configDir, now()).challenge,
          });
        if (grantId) {
          const { id, text } = grants.proposal(grantId);
          return json(200, {
            text,
            challenge: challengeFor(id, text),
            credentialId: passkey()?.credentialId,
          });
        }
        return json(404, { error: "not_found" });
      }
      if (method !== "POST" || request.headers.origin !== origin)
        return json(403, { error: "origin_refused" });
      // Look before reading the body, so that strangers cannot keep a connection busy.
      const window =
        url === "/api/enrol" ? enrolmentWindow(configDir, now()) : undefined;
      if (ticket) entry = options.entries.once(ticket[1]!, ticket[2]!);
      else if (grantId) grantName = grants.proposal(grantId).name;
      else if (!window) return json(404, { error: "not_found" });
      request.setEncoding("utf8");
      let body = "";
      for await (const chunk of request) {
        body += chunk;
        if (body.length > MAX_BODY_BYTES) throw new Error("body_too_large");
      }
      const input = JSON.parse(body) as Record<string, string>;
      if (entry) {
        if (body === '{"cancel":true}') {
          return json(200, { result: entry.cancel() });
        }
        if (JSON.stringify(input) !== body) throw new Error("request_invalid");
        return json(200, await entry.approve(input));
      }
      if (window) {
        const { challenge } = window;
        const passkey = verifyCreation(input, { origin, challenge });
        const offer = offerPasskey(stateDir, passkey, window);
        if (offer.stored) audit.write({ event: "passkey_offered" });
        return json(200, offer);
      }
      await grants.approve(grantId!, input);
      audit.write({ event: "grant_approved", grant: grantName });
      return json(200, { approved: true });
    } catch (error) {
      if (ticket) {
        entry?.cancel();
        return json(400, { error: "request_unknown" });
      }
      const message = error instanceof Error ? error.message : "";
      const code = /^[a-z_]{1,40}$/.test(message) ? message : "request_invalid";
      if (method === "POST" && grantName)
        audit.write({ event: "grant_refused", grant: grantName, reason: code });
      if (!response.headersSent) json(400, { error: code });
    }
  };
}
