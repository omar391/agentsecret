import { test } from "node:test";
import assert from "node:assert/strict";
import { createRequire } from "node:module";
import { build } from "esbuild";
import { mkdir } from "node:fs/promises";
const require = createRequire(new URL("../web/package.json", import.meta.url));
const React = require("react");
const { create, act } = require("react-test-renderer");
const output = new URL("../tmp/tests/web-app.mjs", import.meta.url).pathname;
await mkdir(new URL("../tmp/tests/", import.meta.url), { recursive: true });
await build({
  entryPoints: [new URL("../web/src/App.tsx", import.meta.url).pathname],
  bundle: true,
  format: "esm",
  platform: "node",
  outfile: output,
  plugins: [
    {
      name: "shared-react",
      setup(build) {
        build.onResolve(
          { filter: /^(react(?:\/.*)?|lucide-react)$/ },
          (args) => ({ path: require.resolve(args.path), external: true }),
        );
      },
    },
  ],
});
const { default: App } = await import(output);

/** Visible text of a test instance, in document order. */
const textOf = (node) =>
  typeof node === "string" || typeof node === "number"
    ? String(node)
    : node.children.map(textOf).join("");
const button = (renderer, label) =>
  renderer.root
    .findAllByType("button")
    .find((item) => textOf(item).trim() === label);
const press = async (renderer, label) => {
  const target = button(renderer, label);
  assert.ok(target, "no button: " + label);
  await act(async () => target.props.onClick());
};
const labelled = (renderer, prefix) =>
  renderer.root
    .findAllByType("label")
    .find((label) => textOf(label).trim().startsWith(prefix));
const openKey = async (renderer, name) => {
  const card = renderer.root
    .findAllByProps({ className: "key-card" })
    .find((item) => textOf(item).includes(name));
  assert.ok(card, "no key: " + name);
  await act(async () => card.props.onClick());
};
const openExistingKeyForm = async (renderer) => {
  await press(renderer, "Add key");
  await press(renderer, "Use a key already in your vault");
};
const type = async (node, value) =>
  act(async () => node.props.onChange({ target: { value } }));
const ruleForm = (renderer) =>
  renderer.root.findByProps({ "aria-label": "Access rule" });
const submitRule = async (renderer) =>
  act(async () => {
    await ruleForm(renderer).props.onSubmit({ preventDefault() {} });
  });
const byId = (renderer, id) =>
  renderer.root.findAllByType("input").find((item) => item.props.id === id);
const signedIn = (user = {}) =>
  Response.json({
    authenticated: true,
    user: {
      id: "synthetic-account",
      name: "Synthetic User",
      provider: "github",
      plan: "free",
      quotaUsed: 0,
      quotaLimit: 10000,
      ...user,
    },
  });
/** Mount the dashboard on one tab against a fake API; restored when the test ends. */
async function dashboard(t, tab, respond) {
  const originalWindow = globalThis.window;
  const originalFetch = globalThis.fetch;
  globalThis.window = {
    location: {
      search: "?view=dashboard&tab=" + tab,
      origin: "https://broker.example.test",
    },
  };
  globalThis.fetch = respond;
  let renderer;
  t.after(() => {
    if (renderer) act(() => renderer.unmount());
    globalThis.window = originalWindow;
    globalThis.fetch = originalFetch;
  });
  await act(async () => {
    renderer = create(React.createElement(App));
  });
  return renderer;
}

test("a key's test request submits its alias and exposes broker and transport errors", async (t) => {
  let nextError = { status: 403, error: "policy_denied" };
  let calls = 0;
  const renderer = await dashboard(
    t,
    "simulator",
    async (url, options = {}) => {
      if (url === "/api/auth/me") return signedIn();
      if (url === "/api/user/policies")
        return Response.json({
          policies: [
            {
              alias: "API_TOKEN",
              allowedDomains: ["api.github.com"],
              allowedMethods: ["GET"],
              pathPatterns: ["/repos/*", "/zen"],
              description: "synthetic policy",
            },
          ],
        });
      if (url === "/api/user/vault-connections")
        return Response.json({ providerCapabilities: {}, connections: [] });
      if (url === "/api/user/keys") return Response.json({ keys: [], ci: [] });
      if (url === "/proxy") {
        calls++;
        assert.deepEqual(JSON.parse(options.body), {
          secret_alias: "API_TOKEN",
          url: "https://api.github.com/zen",
          method: "GET",
        });
        if (nextError === null) throw new Error("synthetic transport failure");
        return Response.json(
          { error: nextError.error },
          { status: nextError.status },
        );
      }
      throw new Error("Unexpected UI fixture request: " + url);
    },
  );
  await openKey(renderer, "API_TOKEN");
  await press(renderer, "Test");
  const send = async () => {
    const form = renderer.root
      .findAllByType("form")
      .find((item) => textOf(item).includes("Send request"));
    await act(async () => form.props.onSubmit({ preventDefault() {} }));
  };
  const alertWith = (match) =>
    renderer.root
      .findAllByProps({ role: "alert" })
      .find((node) => textOf(node).includes(match));
  for (const failure of [
    { status: 403, error: "policy_denied" },
    { status: 401, error: "invalid_token" },
    { status: 502, error: "vault_provider_unavailable" },
  ]) {
    nextError = failure;
    await send();
    assert.equal(textOf(alertWith(failure.error)), failure.error);
    assert.ok(
      JSON.stringify(renderer.toJSON()).includes("HTTP " + failure.status),
    );
  }
  nextError = null;
  await send();
  assert.ok(alertWith("Broker request failed"));
  assert.ok(JSON.stringify(renderer.toJSON()).includes("Transport error"));
  assert.equal(calls, 4);
});

test("public funnel omits simulated security proof and stale billing return UI", async (t) => {
  const originalWindow = globalThis.window;
  const originalFetch = globalThis.fetch;
  globalThis.window = {
    location: {
      search: "?view=dashboard&checkout_success=true&plan=pro",
      origin: "http://localhost:8787",
    },
  };
  globalThis.fetch = async () =>
    Response.json({ authenticated: false }, { status: 401 });
  let renderer;
  t.after(() => {
    if (renderer) act(() => renderer.unmount());
    globalThis.window = originalWindow;
    globalThis.fetch = originalFetch;
  });
  await act(async () => {
    renderer = create(React.createElement(App));
  });
  let text = JSON.stringify(renderer.toJSON());
  assert.ok(text.includes("Not signed in"));
  assert.ok(text.includes("http://localhost:8787"));
  assert.ok(!text.includes("Operator session"));
  assert.ok(!text.includes("Production Edge"));
  assert.ok(!text.includes("AstronLab Prod"));
  assert.ok(!text.includes("Billing & Quota"));
  assert.ok(!text.includes("Returned from checkout"));
  const home = renderer.root
    .findAllByType("button")
    .find((button) => button.children.includes("← Back to Public Site"));
  await act(async () => {
    home.props.onClick();
  });
  text = JSON.stringify(renderer.toJSON());
  assert.ok(!text.includes("Zero-Exposure Cryptographic Invariant"));
  assert.ok(!text.includes("Interactive Attack Proof"));
  assert.ok(!text.includes("timer-driven illustration"));
  assert.ok(!text.includes("not a live attack test or a security proof"));
  assert.ok(!text.includes("Execute Attack Simulation"));
  assert.ok(!text.includes("attack-demo"));
  assert.ok(text.includes("How AgentSecret Works"));
});

test("old and unknown tab names land on the new pages, with the server allowance", async (t) => {
  let tab;
  const respond = async (url) => {
    if (url === "/api/auth/me")
      return signedIn({ quotaUsed: 37, quotaLimit: 250 });
    if (url === "/api/user/policies") return Response.json({ policies: [] });
    if (url === "/api/user/vault-connections")
      return Response.json({ providerCapabilities: {}, connections: [] });
    if (url === "/api/user/keys") return Response.json({ keys: [], ci: [] });
    throw new Error("Unexpected UI fixture request: " + url);
  };
  for (tab of ["billing", "unknown", "overview", "secrets"]) {
    await t.test(tab, async (t) => {
      const renderer = await dashboard(t, tab, respond);
      assert.equal(textOf(renderer.root.findByType("h1")), "Keys");
      assert.ok(button(renderer, "Connect a vault"));
      await act(async () =>
        renderer.root.findByProps({ "aria-label": "Account" }).props.onClick(),
      );
      assert.ok(
        textOf(renderer.root).includes("37 of 250 requests used this month"),
      );
      assert.ok(!textOf(renderer.root).includes("Billing"));
    });
  }
  const renderer = await dashboard(t, "oauth", respond);
  // The CLI defaults to the "default" tenant, so a customer's command must
  // name the signed-in account or device approval cannot find the grant.
  assert.equal(
    renderer.root.findByProps({ "aria-label": "Companion login command" }).props
      .value,
    "agentsecret login --server https://broker.example.test --tenant synthetic-account",
  );
});

test("vaults are listed by type and key count, and say which types need a companion", async (t) => {
  const renderer = await dashboard(t, "vaults", async (url) => {
    if (url === "/api/auth/me") return signedIn();
    if (url === "/api/user/policies") return Response.json({ policies: [] });
    if (url === "/api/user/keys")
      return Response.json({
        keys: [
          { connectionId: "c1", reference: "r1", name: "ONE", savedAt: 10 },
        ],
        ci: [],
      });
    if (url === "/api/user/vault-connections")
      return Response.json({
        providerCapabilities: {},
        connections: [
          { id: "c1", alias: "personal", provider: "bitwarden", revision: 1 },
        ],
      });
    return new Response("not found", { status: 404 });
  });
  assert.ok(
    textOf(renderer.root).includes("Bitwarden Secrets Manager · 1 key"),
  );
  await press(renderer, "Add vault");
  const options = renderer.root
    .findByProps({ "aria-label": "Vault type" })
    .findAllByType("option")
    .map(textOf);
  assert.deepEqual(options, [
    "Bitwarden Secrets Manager",
    "Bitwarden Password Manager (needs the companion on your computer)",
    "1Password service account (needs the companion on your computer)",
    "LastPass (needs the companion on your computer)",
  ]);
});

test("policy form exposes a separate exact-reference delete grant", async (t) => {
  const originalWindow = globalThis.window;
  const originalFetch = globalThis.fetch;
  let savedPolicy;
  let policyPostCount = 0;
  globalThis.window = {
    location: {
      search: "?view=dashboard&tab=keys",
      origin: "https://broker.example.test",
    },
  };
  globalThis.fetch = async (url, options = {}) => {
    if (url === "/api/auth/me")
      return Response.json({
        authenticated: true,
        user: {
          id: "synthetic-account",
          name: "Synthetic User",
          provider: "github",
          plan: "free",
          quotaUsed: 0,
          quotaLimit: 10000,
        },
      });
    if (url === "/api/user/policies" && options.method === "POST") {
      policyPostCount++;
      savedPolicy = JSON.parse(options.body);
      return Response.json({ success: true });
    }
    if (url === "/api/user/policies") return Response.json({ policies: [] });
    if (url === "/api/user/vault-connections")
      return Response.json({
        providerCapabilities: {},
        connections: [
          {
            id: "onepassword-delete-policy",
            alias: "personal",
            provider: "onepassword-connect",
            revision: 1,
            capabilities: {
              read: true,
              create: true,
              update: true,
              conditionalUpdate: false,
              verifyAfterWrite: true,
              delete: true,
            },
          },
        ],
      });
    throw new Error("Unexpected policy UI fixture request: " + url);
  };
  let renderer;
  t.after(() => {
    if (renderer) act(() => renderer.unmount());
    globalThis.window = originalWindow;
    globalThis.fetch = originalFetch;
  });
  await act(async () => {
    renderer = create(React.createElement(App));
  });
  await openExistingKeyForm(renderer);
  const labelText = (node) => textOf(node).trim();
  const deleteGrantLabel = renderer.root
    .findAllByType("label")
    .find((label) =>
      labelText(label).includes("Allow deleting this policy’s exact reference"),
    );
  assert.ok(deleteGrantLabel);
  const loginLookupLabel = renderer.root
    .findAllByType("label")
    .find((label) =>
      labelText(label).includes("Allow lookup by this exact login locator"),
    );
  assert.ok(loginLookupLabel);
  await act(async () => {
    deleteGrantLabel
      .findByType("input")
      .props.onChange({ target: { checked: true } });
    loginLookupLabel
      .findByType("input")
      .props.onChange({ target: { checked: true } });
  });
  await act(async () => {
    renderer.root
      .findAllByType("input")
      .find((input) => input.props.placeholder === "Provider reference")
      .props.onChange({
        target: { value: "0123456789abcdef0123456789#field-id" },
      });
    renderer.root
      .findAllByType("input")
      .find((input) => input.props.placeholder === "MY_SERVICE_KEY")
      .props.onChange({ target: { value: "DELETE_ONLY" } });
    byId(renderer, "rule-domains").props.onChange({
      target: { value: "api.github.com" },
    });
    const labelInput = (match) =>
      renderer.root
        .findAllByType("label")
        .find((label) => labelText(label).startsWith(match))
        .findByType("input");
    labelInput("Exact Connect item title").props.onChange({
      target: { value: " Owner pinned work login " },
    });
    labelInput("Exact username").props.onChange({
      target: { value: " synthetic.user@example.test " },
    });
    renderer.root
      .findAllByType("label")
      .find((label) => labelText(label).startsWith("Exact item URLs"))
      .findByType("textarea")
      .props.onChange({ target: { value: "https://login.github.com" } });
    labelInput("Exact password field label").props.onChange({
      target: { value: " password " },
    });
  });
  await submitRule(renderer);
  assert.equal(savedPolicy.alias, "DELETE_ONLY");
  assert.equal(savedPolicy.injectionType, "bearer");
  assert.deepEqual(savedPolicy.allowedMethods, ["GET"]);
  assert.deepEqual(savedPolicy.secretWrite, {
    create: false,
    update: false,
    delete: true,
  });
  assert.deepEqual(savedPolicy.findSelector, {
    kind: "login_lookup",
    title: " Owner pinned work login ",
    username: " synthetic.user@example.test ",
    uris: ["https://login.github.com"],
    fieldId: "field-id",
    fieldPath: " password ",
  });
  assert.equal(Object.hasOwn(savedPolicy, "value"), false);
  await openExistingKeyForm(renderer);
  await act(async () => {
    renderer.root
      .findAllByType("label")
      .find((label) =>
        labelText(label).includes("Allow lookup by this exact login locator"),
      )
      .findByType("input")
      .props.onChange({ target: { checked: true } });
  });
  await act(async () => {
    renderer.root
      .findAllByType("input")
      .find((input) => input.props.placeholder === "Provider reference")
      .props.onChange({
        target: { value: "0123456789abcdef0123456789#field-id" },
      });
    renderer.root
      .findAllByType("input")
      .find((input) => input.props.placeholder === "MY_SERVICE_KEY")
      .props.onChange({ target: { value: "BAD_URI" } });
    byId(renderer, "rule-domains").props.onChange({
      target: { value: "api.github.com" },
    });
    renderer.root
      .findAllByType("label")
      .find((label) => labelText(label).startsWith("Exact Connect item title"))
      .findByType("input")
      .props.onChange({ target: { value: "Title" } });
    renderer.root
      .findAllByType("label")
      .find((label) => labelText(label).startsWith("Exact username"))
      .findByType("input")
      .props.onChange({ target: { value: "user" } });
    renderer.root
      .findAllByType("label")
      .find((label) => labelText(label).startsWith("Exact item URLs"))
      .findByType("textarea")
      .props.onChange({ target: { value: " https://login.github.com " } });
  });
  await submitRule(renderer);
  assert.ok(textOf(ruleForm(renderer)).includes("Check the login lookup"));
  assert.equal(policyPostCount, 1, "padded URL input is refused before POST");
});

test("editing a rule keeps its release and reply opt-ins; a new name never overwrites one", async (t) => {
  const originalWindow = globalThis.window;
  const originalFetch = globalThis.fetch;
  const release = {
    kind: "cloudflare-mint",
    maxTtlSeconds: 600,
    mint: {
      accountId: "0123456789abcdef0123456789abcdef",
      permissionGroups: ["fedcba9876543210fedcba9876543210"],
      resources: {
        "com.cloudflare.api.account.0123456789abcdef0123456789abcdef": "*",
      },
    },
  };
  const saved = [];
  const patched = [];
  globalThis.window = {
    location: {
      search: "?view=dashboard&tab=keys",
      origin: "https://broker.example.test",
    },
  };
  globalThis.fetch = async (url, options = {}) => {
    if (url === "/api/auth/me")
      return Response.json({
        authenticated: true,
        user: {
          id: "synthetic-account",
          name: "Synthetic User",
          provider: "github",
          plan: "free",
          quotaUsed: 0,
          quotaLimit: 10000,
        },
      });
    if (url === "/api/user/policies" && options.method === "POST") {
      saved.push(JSON.parse(options.body));
      return Response.json({ success: true });
    }
    if (url === "/api/user/policies" && options.method === "PATCH") {
      patched.push(JSON.parse(options.body));
      return Response.json({ success: true });
    }
    if (url === "/api/user/policies")
      return Response.json({
        policies: [
          {
            alias: "CF_STAGING_RELEASE",
            description: "Staging parent",
            allowedDomains: ["api.cloudflare.com"],
            allowedMethods: ["GET"],
            injectionType: "bearer",
            connectionId: "bws-release",
            secretId: "11111111-2222-4333-8444-555555555555",
            connectionRevision: 1,
            release,
            response_fields: "full_json",
          },
        ],
      });
    if (url === "/api/user/vault-connections")
      return Response.json({
        providerCapabilities: {},
        connections: [
          {
            id: "bws-release",
            alias: "owner-bws",
            provider: "bitwarden",
            revision: 1,
            capabilities: { read: true },
          },
        ],
      });
    throw new Error("Unexpected policy UI fixture request: " + url);
  };
  let renderer;
  t.after(() => {
    if (renderer) act(() => renderer.unmount());
    globalThis.window = originalWindow;
    globalThis.fetch = originalFetch;
  });
  await act(async () => {
    renderer = create(React.createElement(App));
  });
  await openKey(renderer, "Vault key …5555");
  await press(renderer, "Edit access");
  // Agents know a rule by its name, so an edit cannot rename it.
  assert.equal(byId(renderer, "rule-name").props.readOnly, true);
  await submitRule(renderer);
  await press(renderer, "Add another access rule");
  await type(byId(renderer, "rule-name"), "cf_staging_release");
  await type(byId(renderer, "rule-domains"), "api.cloudflare.com");
  await submitRule(renderer);
  assert.ok(textOf(ruleForm(renderer)).includes("already exists"));
  assert.equal(saved.length, 1);
  await type(byId(renderer, "rule-name"), "NEW_ALIAS");
  await submitRule(renderer);
  assert.equal(saved.length, 2);
  assert.equal(saved[0].alias, "CF_STAGING_RELEASE");
  assert.deepEqual(saved[0].release, release);
  assert.equal(Object.hasOwn(saved[0], "connectionRevision"), false);
  assert.equal(saved[1].alias, "NEW_ALIAS");
  assert.equal(Object.hasOwn(saved[1], "release"), false);
  assert.equal(saved[0].response_fields, "full_json");
  assert.equal(Object.hasOwn(saved[1], "response_fields"), false);

  // Handing over a key asks first; nothing is sent until the owner confirms.
  await press(renderer, "Hand over key: off");
  assert.equal(patched.length, 0);
  await press(renderer, "Allow");
  await press(renderer, "Full replies: on");
  assert.deepEqual(patched, [
    {
      alias: "CF_STAGING_RELEASE",
      agentAccess: { fullReply: true, keyRelease: true },
    },
    {
      alias: "CF_STAGING_RELEASE",
      agentAccess: { fullReply: false, keyRelease: false },
    },
  ]);
});

test("owner approves a public executor and issues a short-lived protected action grant", async (t) => {
  const originalWindow = globalThis.window;
  const originalFetch = globalThis.fetch;
  const publicJwk = {
    kty: "EC",
    crv: "P-256",
    x: "synthetic-x-coordinate",
    y: "synthetic-y-coordinate",
  };
  const executorId = "exe_" + "A".repeat(43);
  let executors = [];
  let grants = [];
  let approvedBody;
  let issuedBody;
  globalThis.window = {
    location: {
      search: "?view=dashboard&tab=developer",
      origin: "https://broker.example.test",
    },
  };
  globalThis.fetch = async (url, options = {}) => {
    if (url === "/api/auth/me")
      return Response.json({
        authenticated: true,
        user: {
          id: "synthetic-account",
          name: "Synthetic User",
          provider: "github",
          plan: "free",
          quotaUsed: 0,
          quotaLimit: 10000,
        },
      });
    if (url === "/api/user/policies")
      return Response.json({
        policies: [
          {
            alias: "LOGIN",
            domains: "app.example.com",
            methods: "GET",
            injectionType: "bearer",
            desc: "synthetic login",
          },
        ],
      });
    if (url === "/api/user/vault-connections")
      return Response.json({ providerCapabilities: {}, connections: [] });
    if (url === "/api/executor/identities") return Response.json({ executors });
    if (url === "/api/executor/grants" && !options.method)
      return Response.json({ grants });
    if (url === "/api/executor/approve") {
      approvedBody = JSON.parse(options.body);
      executors = [
        {
          executorId,
          thumbprint: "synthetic-thumbprint",
          createdAt: 1000,
          enrolledAt: 2000,
        },
      ];
      return Response.json({ executorId, status: "enrolled" });
    }
    if (url === "/api/executor/grants" && options.method === "POST") {
      issuedBody = JSON.parse(options.body);
      const grant = {
        grantId: "bg1.c3ludGhldGlj.aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        executorId,
        alias: "LOGIN",
        origin: "https://app.example.com",
        kinds: ["fill", "totp"],
        fieldSelector: "#password",
        expiresAt: 3000,
        redeemedAt: null,
        revokedAt: null,
      };
      grants = [grant];
      return Response.json(grant, { status: 201 });
    }
    throw new Error("Unexpected executor UI fixture request: " + url);
  };
  let renderer;
  t.after(() => {
    if (renderer) act(() => renderer.unmount());
    globalThis.window = originalWindow;
    globalThis.fetch = originalFetch;
  });
  await act(async () => {
    renderer = create(React.createElement(App));
  });

  const publicInput = renderer.root.findByProps({
    "aria-label": "Public executor identity JSON",
  });
  await act(async () => {
    publicInput.props.onChange({
      target: {
        value: JSON.stringify({
          status: "executor_identity",
          identity: {
            version: 1,
            executorId,
            createdAt: 1000,
            publicJwk,
          },
        }),
      },
    });
  });
  const approveForm = renderer.root
    .findAllByType("form")
    .find((form) =>
      form
        .findAllByType("button")
        .some((button) => button.children.includes("Approve public identity")),
    );
  await act(async () => {
    await approveForm.props.onSubmit({ preventDefault() {} });
  });
  assert.deepEqual(approvedBody, {
    executorId,
    publicJwk,
    createdAt: 1000,
  });
  assert.ok(JSON.stringify(renderer.toJSON()).includes(executorId));

  const setValue = async (label, value) => {
    await act(async () => {
      renderer.root
        .findByProps({ "aria-label": label })
        .props.onChange({ target: { value } });
    });
  };
  await setValue("Protected action executor", executorId);
  await setValue("Protected action alias", "LOGIN");
  await setValue("Protected action origin", "https://app.example.com");
  await setValue("Protected action kinds", "fill,totp");
  await setValue("Protected action field selector", "#password");
  const issueForm = renderer.root
    .findAllByType("form")
    .find((form) =>
      form
        .findAllByType("button")
        .some((button) => button.children.includes("Issue 60-second grant")),
    );
  await act(async () => {
    await issueForm.props.onSubmit({ preventDefault() {} });
  });
  assert.deepEqual(issuedBody, {
    executorId,
    alias: "LOGIN",
    origin: "https://app.example.com",
    kinds: ["fill", "totp"],
    fieldSelector: "#password",
    expiresIn: 60,
  });
  const rendered = JSON.stringify(renderer.toJSON());
  assert.ok(rendered.includes("bg1.c3ludGhldGlj"));
  assert.ok(rendered.includes("Issued bg1.c3ludGhldGlj"));
});

test("existing Connect policies can edit or clear their pinned login locator", async (t) => {
  const originalWindow = globalThis.window;
  const originalFetch = globalThis.fetch;
  const policy = {
    alias: "EXISTING_LOGIN",
    description: "existing policy",
    allowedDomains: ["api.github.com"],
    allowedMethods: ["GET"],
    injectionType: "bearer",
    connectionId: "onepassword-edit-locator",
    connectionRevision: 1,
    secretId: "0123456789abcdef0123456789#field%2Did",
    secretWrite: { update: true },
  };
  let patchBody;
  globalThis.window = {
    location: {
      search: "?view=dashboard&tab=keys",
      origin: "https://broker.example.test",
    },
  };
  globalThis.fetch = async (url, options = {}) => {
    if (url === "/api/auth/me")
      return Response.json({
        authenticated: true,
        user: {
          id: "synthetic-account",
          name: "Synthetic User",
          provider: "github",
          plan: "free",
          quotaUsed: 0,
          quotaLimit: 10000,
        },
      });
    if (url === "/api/user/policies" && options.method === "PATCH") {
      patchBody = JSON.parse(options.body);
      return Response.json({ success: true });
    }
    if (url === "/api/user/policies")
      return Response.json({ policies: [policy] });
    if (url === "/api/user/vault-connections")
      return Response.json({
        providerCapabilities: {},
        connections: [
          {
            id: policy.connectionId,
            alias: "personal",
            provider: "onepassword-connect",
            revision: 1,
            capabilities: { read: true, create: true, update: true },
          },
        ],
      });
    throw new Error("Unexpected policy edit fixture request: " + url);
  };
  let renderer;
  t.after(() => {
    if (renderer) act(() => renderer.unmount());
    globalThis.window = originalWindow;
    globalThis.fetch = originalFetch;
  });
  await act(async () => {
    renderer = create(React.createElement(App));
  });
  await act(async () => new Promise((resolve) => setTimeout(resolve, 0)));
  await openKey(renderer, "EXISTING_LOGIN");
  const configure = renderer.root
    .findAllByType("button")
    .find((button) => button.children.includes("Configure login lookup"));
  assert.ok(configure);
  await act(async () => configure.props.onClick());
  const findLabel = (prefix) =>
    renderer.root
      .findAllByType("label")
      .find((label) => labelText(label).includes(prefix));
  const labelText = (node) =>
    node.children
      .map((child) =>
        typeof child === "string"
          ? child
          : child?.children
            ? labelText(child)
            : "",
      )
      .join("");
  assert.ok(
    findLabel("Enable this exact login lookup"),
    renderer.root.findAllByType("label").map(labelText).join(" | "),
  );
  const toggle = findLabel("Enable this exact login lookup").findByType(
    "input",
  );
  await act(async () => toggle.props.onChange({ target: { checked: true } }));
  await act(async () => {
    findLabel("Exact Connect item title")
      .findByType("input")
      .props.onChange({
        target: { value: " Existing login " },
      });
    findLabel("Exact username")
      .findByType("input")
      .props.onChange({
        target: { value: " owner@example.test " },
      });
    findLabel("Exact item URLs")
      .findByType("textarea")
      .props.onChange({
        target: { value: "https://login.github.com" },
      });
  });
  const form = renderer.root
    .findAllByType("form")
    .find(
      (item) => item.props["aria-label"] === "Edit login lookup EXISTING_LOGIN",
    );
  assert.ok(form);
  await act(async () => form.props.onSubmit({ preventDefault() {} }));
  assert.deepEqual(patchBody, {
    alias: "EXISTING_LOGIN",
    findSelector: {
      kind: "login_lookup",
      title: " Existing login ",
      username: " owner@example.test ",
      uris: ["https://login.github.com"],
      fieldId: "field-id",
    },
  });
});

test("policy form clears a hidden Connect login locator when changing providers", async (t) => {
  const originalWindow = globalThis.window;
  const originalFetch = globalThis.fetch;
  let savedPolicy;
  globalThis.window = {
    location: {
      search: "?view=dashboard&tab=keys",
      origin: "https://broker.example.test",
    },
  };
  globalThis.fetch = async (url, options = {}) => {
    if (url === "/api/auth/me")
      return Response.json({
        authenticated: true,
        user: {
          id: "synthetic-account",
          name: "Synthetic User",
          provider: "github",
          plan: "free",
          quotaUsed: 0,
          quotaLimit: 10000,
        },
      });
    if (url === "/api/user/policies" && options.method === "POST") {
      savedPolicy = JSON.parse(options.body);
      return Response.json({ success: true });
    }
    if (url === "/api/user/policies") return Response.json({ policies: [] });
    if (url === "/api/user/vault-connections")
      return Response.json({
        providerCapabilities: {},
        connections: [
          {
            id: "connect-policy",
            alias: "connect",
            provider: "onepassword-connect",
            revision: 1,
            capabilities: { read: true },
          },
          {
            id: "bws-policy",
            alias: "bws",
            provider: "bitwarden_secrets",
            revision: 1,
            capabilities: { read: true },
          },
        ],
      });
    throw new Error("Unexpected policy UI fixture request: " + url);
  };
  let renderer;
  t.after(() => {
    if (renderer) act(() => renderer.unmount());
    globalThis.window = originalWindow;
    globalThis.fetch = originalFetch;
  });
  await act(async () => {
    renderer = create(React.createElement(App));
  });
  await openExistingKeyForm(renderer);
  const labelText = (node) => textOf(node).trim();
  const loginLookupLabel = renderer.root
    .findAllByType("label")
    .find((label) =>
      labelText(label).includes("Allow lookup by this exact login locator"),
    );
  assert.ok(loginLookupLabel);
  await act(async () => {
    loginLookupLabel
      .findByType("input")
      .props.onChange({ target: { checked: true } });
  });
  const connectionSelect = renderer.root
    .findAllByType("label")
    .find((label) => labelText(label).startsWith("Vault"))
    .findByType("select");
  await act(async () => {
    connectionSelect.props.onChange({ target: { value: "bws-policy" } });
  });
  assert.equal(
    renderer.root
      .findAllByType("label")
      .some((label) =>
        labelText(label).includes("Allow lookup by this exact login locator"),
      ),
    false,
  );
  await act(async () => {
    renderer.root
      .findAllByType("input")
      .find((input) => input.props.placeholder === "Provider reference")
      .props.onChange({ target: { value: "0123456789abcdef0123456789" } });
    renderer.root
      .findAllByType("input")
      .find((input) => input.props.placeholder === "MY_SERVICE_KEY")
      .props.onChange({ target: { value: "BWS_ALIAS" } });
    byId(renderer, "rule-domains").props.onChange({
      target: { value: "api.github.com" },
    });
  });
  await submitRule(renderer);
  assert.equal(savedPolicy.connectionId, "bws-policy");
  assert.equal(Object.hasOwn(savedPolicy, "findSelector"), false);
});

test("policy form clears the locator opt-in when a connection disappears", async (t) => {
  const originalWindow = globalThis.window;
  const originalFetch = globalThis.fetch;
  let savedPolicy;
  let connections = [
    {
      id: "connect-policy",
      alias: "connect",
      provider: "onepassword-connect",
      revision: 1,
      capabilities: { read: true },
    },
    {
      id: "bws-policy",
      alias: "bws",
      provider: "bitwarden_secrets",
      revision: 1,
      capabilities: { read: true },
    },
  ];
  globalThis.window = {
    location: {
      search: "?view=dashboard&tab=keys",
      origin: "https://broker.example.test",
    },
  };
  globalThis.fetch = async (url, options = {}) => {
    if (url === "/api/auth/me")
      return Response.json({
        authenticated: true,
        user: {
          id: "synthetic-account",
          name: "Synthetic User",
          provider: "github",
          plan: "free",
          quotaUsed: 0,
          quotaLimit: 10000,
        },
      });
    if (url === "/api/user/policies" && options.method === "POST") {
      savedPolicy = JSON.parse(options.body);
      return Response.json({ success: true });
    }
    if (url === "/api/user/policies") return Response.json({ policies: [] });
    if (
      url.startsWith("/api/user/vault-connections?id=") &&
      options.method === "DELETE"
    ) {
      connections = connections.filter(
        (connection) => connection.id !== "connect-policy",
      );
      return Response.json({ success: true });
    }
    if (url === "/api/user/vault-connections")
      return Response.json({ providerCapabilities: {}, connections });
    throw new Error("Unexpected policy UI fixture request: " + url);
  };
  let renderer;
  t.after(() => {
    if (renderer) act(() => renderer.unmount());
    globalThis.window = originalWindow;
    globalThis.fetch = originalFetch;
  });
  await act(async () => {
    renderer = create(React.createElement(App));
  });
  await openExistingKeyForm(renderer);
  const labelText = (node) => textOf(node).trim();
  const loginLookupLabel = () =>
    renderer.root
      .findAllByType("label")
      .find((label) =>
        labelText(label).includes("Allow lookup by this exact login locator"),
      );
  assert.ok(loginLookupLabel());
  await act(async () => {
    loginLookupLabel()
      .findByType("input")
      .props.onChange({ target: { checked: true } });
  });
  await act(async () =>
    renderer.root.findByProps({ "aria-label": "Close dialog" }).props.onClick(),
  );
  const navButton = (name) =>
    renderer.root
      .findAllByProps({ className: "nav-item" })
      .find((item) => textOf(item) === name);
  await act(async () => {
    navButton("Vaults").props.onClick();
  });
  await act(async () => {
    await renderer.root
      .findAllByType("button")
      .find((button) => button.children.includes("Disconnect"))
      .props.onClick();
  });
  // Disconnecting is destructive, so the dashboard asks for confirmation.
  await act(async () => {
    await renderer.root
      .findAllByType("button")
      .find((button) => button.children.includes("Disconnect vault"))
      .props.onClick();
  });
  await act(async () => {
    navButton("Keys").props.onClick();
  });
  await openExistingKeyForm(renderer);
  assert.equal(loginLookupLabel(), undefined);
  await act(async () => {
    renderer.root
      .findAllByType("input")
      .find((input) => input.props.placeholder === "Provider reference")
      .props.onChange({ target: { value: "0123456789abcdef0123456789" } });
    renderer.root
      .findAllByType("input")
      .find((input) => input.props.placeholder === "MY_SERVICE_KEY")
      .props.onChange({ target: { value: "AFTER_DISCONNECT" } });
    byId(renderer, "rule-domains").props.onChange({
      target: { value: "api.github.com" },
    });
  });
  await submitRule(renderer);
  assert.equal(savedPolicy.connectionId, "bws-policy");
  assert.equal(Object.hasOwn(savedPolicy, "findSelector"), false);
});

test("Add key creates, updates and confirms exact-field deletion; agent requests are fulfilled", async (t) => {
  const originalWindow = globalThis.window;
  const originalFetch = globalThis.fetch;
  const calls = [];
  const compareCalls = [];
  const ensureCalls = [];
  const deleteCalls = [];
  const privateInputCalls = [];
  const privateInputPageCalls = [];
  const privateInputCursor = `private-input-active:${String(
    Math.floor(Date.now() / 1000),
  ).padStart(12, "0")}:${"c".repeat(43)}`;
  const privateInputRequest = {
    requestId: "r".repeat(43),
    alias: "MCP_WRITE",
    intent: "ensure",
    target: "0123456789abcdef0123456789#mcp-field",
    connectionId: "onepassword-create",
    expiresAt: Math.floor(Date.now() / 1000) + 1800,
    status: "pending",
  };
  const olderPrivateInputRequest = {
    ...privateInputRequest,
    requestId: "s".repeat(43),
    target: "Older pending request",
  };
  globalThis.window = {
    location: {
      search: "?view=dashboard&tab=secrets",
      origin: "https://broker.example.test",
    },
  };
  globalThis.fetch = async (url, options = {}) => {
    if (url === "/api/auth/me")
      return Response.json({
        authenticated: true,
        user: {
          id: "customer-one",
          name: "Customer One",
          provider: "github",
          plan: "free",
          quotaUsed: 0,
          quotaLimit: 10000,
        },
      });
    if (url === "/api/user/policies") return Response.json({ policies: [] });
    if (String(url).startsWith("/api/user/secrets/private-inputs")) {
      if (options.method === "POST") {
        privateInputCalls.push(JSON.parse(options.body));
        return Response.json({
          status: "unchanged",
          reference: "0123456789abcdef0123456789#mcp-field",
          verified: true,
          replayed: false,
        });
      }
      if (String(url).includes("?cursor=")) {
        privateInputPageCalls.push(String(url));
        return Response.json({
          requests: [olderPrivateInputRequest],
          nextCursor: null,
        });
      }
      return Response.json({
        requests: [privateInputRequest],
        nextCursor: privateInputCursor,
      });
    }
    if (url === "/api/user/vault-connections")
      return Response.json({
        providerCapabilities: {},
        connections: [
          {
            id: "bitwarden-read-only",
            alias: "work-bws",
            provider: "bitwarden",
            revision: 1,
            capabilities: {
              read: true,
              create: false,
              update: false,
              conditionalUpdate: false,
              verifyAfterWrite: false,
              delete: false,
            },
          },
          {
            id: "onepassword-create",
            alias: "personal-op",
            provider: "onepassword-connect",
            revision: 1,
            capabilities: {
              read: true,
              create: true,
              update: true,
              conditionalUpdate: false,
              verifyAfterWrite: true,
              delete: true,
            },
          },
          {
            id: "onepassword-other",
            alias: "shared-op",
            provider: "onepassword-connect",
            revision: 1,
            capabilities: {
              read: true,
              create: true,
              update: true,
              conditionalUpdate: false,
              verifyAfterWrite: true,
              delete: true,
            },
          },
          {
            id: "onepassword-service-account",
            alias: "team-op",
            provider: "onepassword-service-account",
            revision: 1,
            capabilities: {
              read: false,
              create: false,
              update: false,
              conditionalUpdate: false,
              verifyAfterWrite: false,
              delete: false,
            },
          },
        ],
      });
    if (url === "/api/user/secrets/save") {
      const body = JSON.parse(options.body);
      calls.push(body);
      if (calls.length === 1)
        return new Response('{"status":', { status: 200 });
      if (calls.length === 2)
        return Response.json({ error: "unauthorized" }, { status: 401 });
      if (calls.length === 3) return new Response("not-json", { status: 409 });
      return Response.json({
        status: "created",
        reference: "0123456789abcdef0123456789#field-id",
        verified: true,
        replayed: true,
      });
    }
    if (url === "/api/user/secrets/update") {
      calls.push(JSON.parse(options.body));
      return Response.json({
        status: "updated",
        reference: "0123456789abcdef0123456789#field-id",
        verified: true,
        replayed: false,
      });
    }
    if (url === "/api/user/secrets/compare") {
      const body = JSON.parse(options.body);
      compareCalls.push(body);
      return Response.json({
        matches: body.value !== "synthetic-ensure-changed-value",
      });
    }
    if (url === "/api/user/secrets/ensure") {
      const body = JSON.parse(options.body);
      ensureCalls.push(body);
      return Response.json({
        status:
          body.value === "synthetic-ensure-matching-value"
            ? "unchanged"
            : "updated",
        reference: body.reference,
        verified: true,
      });
    }
    if (url === "/api/user/secrets/delete") {
      deleteCalls.push(JSON.parse(options.body));
      if (deleteCalls.length === 1)
        return new Response('{"status":', { status: 200 });
      return Response.json({
        status: "deleted",
        reference: "0123456789abcdef0123456789#field-id",
        verified: true,
        replayed: true,
      });
    }
    if (url === "/api/user/keys") return Response.json({ keys: [], ci: [] });
    throw new Error("Unexpected UI fixture request: " + url);
  };

  let renderer;
  t.after(() => {
    if (renderer) act(() => renderer.unmount());
    globalThis.window = originalWindow;
    globalThis.fetch = originalFetch;
  });
  await act(async () => {
    renderer = create(React.createElement(App));
  });

  await press(renderer, "Add key");

  const destination = renderer.root.findByProps({
    "aria-label": "Destination connection",
  });
  const options = destination.findAllByType("option");
  assert.equal(
    options.find((option) => option.props.value === "bitwarden-read-only").props
      .disabled,
    true,
  );
  assert.equal(
    options.find(
      (option) => option.props.value === "onepassword-service-account",
    ).props.disabled,
    true,
  );

  await act(async () => {
    destination.props.onChange({ target: { value: "onepassword-create" } });
  });
  const title = renderer.root.findByProps({ "aria-label": "Secret title" });
  const value = renderer.root.findByProps({ "aria-label": "Secret value" });
  assert.equal(value.props.type, "password");
  assert.equal(value.props.autoComplete, "new-password");
  await act(async () => {
    title.props.onChange({ target: { value: "API credential" } });
    value.props.onChange({ target: { value: "synthetic-secret-value" } });
  });

  const form = renderer.root.findByProps({ "aria-label": "Save secret" });
  await act(async () => {
    await form.props.onSubmit({ preventDefault() {} });
  });
  const unknown = renderer.root
    .findAllByProps({ role: "alert" })
    .find((node) =>
      node.children.join("").includes("outcome is not confirmed"),
    );
  assert.ok(unknown);
  assert.equal(destination.props.disabled, true);
  assert.equal(title.props.disabled, true);
  assert.equal(value.props.disabled, true);
  const retry = renderer.root
    .findAllByType("button")
    .find((button) => button.children.includes("Retry safely"));
  assert.ok(retry);
  const operationId = calls[0].operationId;
  assert.match(operationId, /^save_[A-Za-z0-9_-]{20,128}$/);
  assert.deepEqual(calls[0], {
    connectionId: "onepassword-create",
    operationId,
    title: "API credential",
    value: "synthetic-secret-value",
  });

  await act(async () => {
    await form.props.onSubmit({ preventDefault() {} });
  });
  assert.equal(calls.length, 2);
  assert.equal(calls[1].operationId, operationId);
  assert.equal(title.props.disabled, true);
  assert.equal(value.props.disabled, true);
  assert.match(JSON.stringify(renderer.toJSON()), /outcome is not confirmed/);

  await act(async () => {
    await form.props.onSubmit({ preventDefault() {} });
  });
  assert.equal(calls.length, 3);
  assert.equal(calls[2].operationId, operationId);
  assert.equal(title.props.disabled, true);
  assert.equal(value.props.disabled, true);
  assert.match(JSON.stringify(renderer.toJSON()), /outcome is not confirmed/);

  await act(async () => {
    await form.props.onSubmit({ preventDefault() {} });
  });
  assert.equal(calls.length, 4);
  assert.equal(calls[2].value, "synthetic-secret-value");
  assert.equal(calls[3].operationId, operationId);
  assert.equal(calls[3].value, "synthetic-secret-value");
  assert.equal(value.props.value, "");
  const rendered = JSON.stringify(renderer.toJSON());
  assert.equal(rendered.includes("synthetic-secret-value"), false);
  assert.match(rendered, /created.*and verified/);
  assert.match(rendered, /0123456789abcdef0123456789#field-id/);

  const reference = "0123456789abcdef0123456789#field-id";

  const operationMode = renderer.root.findByProps({
    "aria-label": "Secret operation",
  });
  await act(async () => {
    operationMode.props.onChange({ target: { value: "update" } });
  });
  const updateReference = renderer.root.findByProps({
    "aria-label": "Update secret reference",
  });
  const updateValue = renderer.root.findByProps({
    "aria-label": "Secret value",
  });
  await act(async () => {
    updateReference.props.onChange({ target: { value: reference } });
    updateValue.props.onChange({ target: { value: "synthetic-update-value" } });
  });
  await act(async () => {
    await renderer.root
      .findByProps({ "aria-label": "Save secret" })
      .props.onSubmit({ preventDefault() {} });
  });
  assert.equal(calls.length, 5);
  assert.equal(
    JSON.stringify(calls[4]),
    JSON.stringify({
      connectionId: "onepassword-create",
      operationId: calls[4].operationId,
      reference,
      value: "synthetic-update-value",
    }),
  );
  assert.match(calls[4].operationId, /^save_[A-Za-z0-9_-]{20,128}$/);
  assert.equal(
    renderer.root.findByProps({ "aria-label": "Secret value" }).props.value,
    "",
  );
  assert.match(JSON.stringify(renderer.toJSON()), /updated.*and verified/);
  assert.equal(
    JSON.stringify(renderer.toJSON()).includes("synthetic-update-value"),
    false,
  );

  await act(async () => {
    updateReference.props.onChange({ target: { value: reference } });
    updateValue.props.onChange({
      target: { value: "synthetic-private-compare-ui-value" },
    });
  });
  const compareButton = renderer.root
    .findAllByType("button")
    .find((button) => button.children.includes("Compare privately"));
  assert.ok(compareButton);
  assert.equal(compareButton.props.disabled, false);
  await act(async () => {
    await compareButton.props.onClick();
  });
  assert.deepEqual(compareCalls, [
    {
      connectionId: "onepassword-create",
      reference,
      value: "synthetic-private-compare-ui-value",
    },
  ]);
  assert.equal(updateValue.props.value, "");
  assert.match(JSON.stringify(renderer.toJSON()), /matches the field/);
  assert.equal(
    JSON.stringify(renderer.toJSON()).includes(
      "synthetic-private-compare-ui-value",
    ),
    false,
  );
  assert.equal(calls.length, 5, "comparison does not dispatch a write");

  await act(async () => {
    updateValue.props.onChange({
      target: { value: "synthetic-ensure-matching-value" },
    });
  });
  const ensureButton = () =>
    renderer.root
      .findAllByType("button")
      .find(
        (button) =>
          button.children.includes("Ensure field") &&
          typeof button.props.onClick === "function",
      );
  assert.ok(ensureButton());
  await act(async () => {
    await ensureButton().props.onClick();
  });
  assert.equal(calls.length, 5, "ensure uses its atomic customer endpoint");
  assert.equal(ensureCalls.length, 1);
  assert.equal(ensureCalls[0].connectionId, "onepassword-create");
  assert.equal(ensureCalls[0].reference, reference);
  assert.equal(updateValue.props.value, "");
  assert.match(JSON.stringify(renderer.toJSON()), /field already matches/i);
  assert.equal(
    JSON.stringify(renderer.toJSON()).includes(
      "synthetic-ensure-matching-value",
    ),
    false,
  );

  await act(async () => {
    updateValue.props.onChange({
      target: { value: "synthetic-ensure-changed-value" },
    });
  });
  await act(async () => {
    await ensureButton().props.onClick();
  });
  assert.equal(calls.length, 5, "ensure stays one atomic endpoint call");
  assert.equal(ensureCalls.length, 2);
  assert.equal(ensureCalls[1].reference, reference);
  assert.equal(ensureCalls[1].value, "synthetic-ensure-changed-value");
  assert.equal(updateValue.props.value, "");
  assert.match(
    JSON.stringify(renderer.toJSON()),
    /field differed.*updated and verified/i,
  );
  assert.equal(
    JSON.stringify(renderer.toJSON()).includes(
      "synthetic-ensure-changed-value",
    ),
    false,
  );

  await act(async () => {
    operationMode.props.onChange({ target: { value: "delete" } });
  });
  const deleteReference = renderer.root.findByProps({
    "aria-label": "Delete secret reference",
  });
  await act(async () => {
    deleteReference.props.onChange({ target: { value: reference } });
  });
  const deleteButton = () =>
    renderer.root
      .findAllByType("button")
      .find((button) => button.children.includes("Delete field"));
  assert.equal(deleteButton().props.disabled, true);
  assert.equal(
    renderer.root.findAllByProps({ "aria-label": "Secret value" }).length,
    0,
  );
  const deleteConfirmation = renderer.root.findByProps({
    "aria-label": "Confirm exact field deletion",
  });
  await act(async () => {
    deleteConfirmation.props.onChange({ target: { checked: true } });
  });
  assert.equal(deleteButton().props.disabled, false);
  await act(async () => {
    destination.props.onChange({ target: { value: "onepassword-other" } });
  });
  assert.equal(deleteConfirmation.props.checked, false);
  assert.equal(deleteButton().props.disabled, true);
  await act(async () => {
    destination.props.onChange({ target: { value: "onepassword-create" } });
  });
  assert.equal(deleteConfirmation.props.checked, false);
  assert.equal(deleteButton().props.disabled, true);
  await act(async () => {
    deleteConfirmation.props.onChange({ target: { checked: true } });
  });
  assert.equal(deleteButton().props.disabled, false);
  const saveForm = renderer.root.findByProps({ "aria-label": "Save secret" });
  await act(async () => {
    await saveForm.props.onSubmit({ preventDefault() {} });
  });
  assert.match(
    JSON.stringify(renderer.toJSON()),
    /operation outcome is not confirmed/,
  );
  assert.equal(deleteCalls.length, 1);
  assert.deepEqual(deleteCalls[0], {
    connectionId: "onepassword-create",
    operationId: deleteCalls[0].operationId,
    reference,
  });
  assert.match(deleteCalls[0].operationId, /^save_[A-Za-z0-9_-]{20,128}$/);
  assert.equal(Object.hasOwn(deleteCalls[0], "value"), false);
  await act(async () => {
    await saveForm.props.onSubmit({ preventDefault() {} });
  });
  assert.equal(deleteCalls.length, 2);
  assert.equal(deleteCalls[1].operationId, deleteCalls[0].operationId);
  assert.deepEqual(deleteCalls[1], deleteCalls[0]);
  assert.match(
    JSON.stringify(renderer.toJSON()),
    /Secret field deleted.*and verified/,
  );
  assert.equal(
    JSON.stringify(renderer.toJSON()).includes("synthetic-secret-value"),
    false,
  );

  const privateForm = renderer.root.findByProps({
    "aria-label": "Fulfill save request for MCP_WRITE",
  });
  const privateValue = privateForm.findByType("input");
  assert.equal(privateValue.props.type, "password");
  assert.equal(privateValue.props.disabled, false);
  await act(async () => {
    privateValue.props.onChange({ target: { value: "owner-private-value" } });
  });
  const privateSubmit = privateForm.findByType("button");
  assert.equal(privateSubmit.props.disabled, false);
  await act(async () => {
    privateForm.props.onSubmit({ preventDefault() {} });
    await new Promise((resolve) => setImmediate(resolve));
  });
  assert.deepEqual(privateInputCalls, [
    {
      requestId: privateInputRequest.requestId,
      value: "owner-private-value",
    },
  ]);
  assert.equal(
    JSON.stringify(renderer.toJSON()).includes("owner-private-value"),
    false,
  );
  assert.match(
    JSON.stringify(renderer.toJSON()),
    /Already matched; no write was made/,
  );

  const olderRequestsButton = renderer.root
    .findAllByType("button")
    .find((button) => button.children.includes("Show older requests"));
  assert.ok(olderRequestsButton);
  olderPrivateInputRequest.expiresAt = Math.floor(Date.now() / 1000) - 1;
  await act(async () => {
    await olderRequestsButton.props.onClick();
  });
  assert.deepEqual(privateInputPageCalls, [
    `/api/user/secrets/private-inputs?cursor=${encodeURIComponent(privateInputCursor)}`,
  ]);
  assert.equal(
    renderer.root.findAllByProps({
      "aria-label": "Fulfill save request for MCP_WRITE",
    }).length,
    0,
  );
  assert.match(JSON.stringify(renderer.toJSON()), /Older pending request/);
  assert.match(
    JSON.stringify(renderer.toJSON()),
    /This request expired before it was fulfilled/,
  );
});

test("one list joins saved keys, their rules and CI, and changes access from there", async (t) => {
  const posted = [];
  const deleted = [];
  let policies = [
    {
      alias: "DEPLOY",
      description: "",
      allowedDomains: ["api.example.com"],
      allowedMethods: ["GET"],
      pathPatterns: ["/v1/verify"],
      injectionType: "header",
      headerName: "x-api-key",
      connectionId: "c1",
      connectionRevision: 1,
      secretId: "ref-deploy",
    },
  ];
  const renderer = await dashboard(t, "keys", async (url, options = {}) => {
    if (url === "/api/auth/me") return signedIn();
    if (url === "/api/user/policies" && options.method === "POST") {
      posted.push(JSON.parse(options.body));
      return Response.json({ success: true });
    }
    if (url.startsWith("/api/user/policies?alias=")) {
      deleted.push(url);
      policies = [];
      return Response.json({ success: true });
    }
    if (url === "/api/user/policies") return Response.json({ policies });
    if (url === "/api/user/vault-connections")
      return Response.json({
        providerCapabilities: {},
        connections: [
          { id: "c1", alias: "work", provider: "bitwarden", revision: 2 },
        ],
      });
    if (url === "/api/user/keys")
      return Response.json({
        keys: [
          {
            connectionId: "c1",
            reference: "ref-deploy",
            name: "DEPLOY_TOKEN",
            savedAt: 1798700000,
          },
          {
            connectionId: "c1",
            reference: "ref-mail",
            name: "MAIL_KEY",
            savedAt: 1798700000,
          },
        ],
        ci: [
          {
            alias: "DEPLOY",
            workflow: "example/tools/.github/workflows/check.yml",
            ref: "refs/heads/main",
            proxy: true,
            release: false,
          },
        ],
      });
    throw new Error("Unexpected UI fixture request: " + url);
  });
  const card = (name) =>
    textOf(
      renderer.root
        .findAllByProps({ className: "key-card" })
        .find((item) => textOf(item).includes(name)),
    );
  assert.match(card("MAIL_KEY"), /No access.*No agent can use this key yet/);
  // The vault's credentials were replaced after this rule was saved.
  assert.match(card("DEPLOY_TOKEN"), /Paused.*Agents call it DEPLOY .*CI too/);

  await press(renderer, "Table");
  const table = textOf(renderer.root.findByType("table"));
  assert.ok(table.includes("/v1/verify"));
  assert.ok(table.includes("Not set up"));
  await press(renderer, "List");

  await openKey(renderer, "DEPLOY_TOKEN");
  assert.ok(
    textOf(renderer.root).includes("example/tools · check.yml · main branch"),
  );
  await press(renderer, "Turn back on");
  assert.equal(posted.length, 0, "turning a rule back on asks first");
  await press(renderer, "Turn on");
  assert.equal(Object.hasOwn(posted[0], "connectionRevision"), false);
  assert.equal(posted[0].headerName, "x-api-key");
  assert.deepEqual(posted[0].pathPatterns, ["/v1/verify"]);

  await press(renderer, "Remove access");
  assert.equal(deleted.length, 0, "removing access asks first");
  await press(renderer, "Remove");
  assert.deepEqual(deleted, ["/api/user/policies?alias=DEPLOY"]);
  assert.ok(
    textOf(renderer.root).includes("No agent or CI job can use this key yet"),
  );
});

test("allowing access starts from the key's name and needs a path for anything but GET", async (t) => {
  const posted = [];
  const renderer = await dashboard(t, "keys", async (url, options = {}) => {
    if (url === "/api/auth/me") return signedIn();
    if (url === "/api/user/policies" && options.method === "POST") {
      posted.push(JSON.parse(options.body));
      return posted.length === 1
        ? Response.json({ error: "invalid_policy_domain" }, { status: 400 })
        : Response.json({ success: true });
    }
    if (url === "/api/user/policies") return Response.json({ policies: [] });
    if (url === "/api/user/vault-connections")
      return Response.json({
        providerCapabilities: {},
        connections: [
          { id: "c1", alias: "work", provider: "bitwarden", revision: 1 },
        ],
      });
    if (url === "/api/user/keys")
      return Response.json({
        keys: [
          {
            connectionId: "c1",
            reference: "ref-mail",
            name: "Mail key",
            savedAt: 1798700000,
          },
        ],
        ci: [],
      });
    throw new Error("Unexpected UI fixture request: " + url);
  });
  await openKey(renderer, "Mail key");
  await press(renderer, "Allow access");
  assert.equal(byId(renderer, "rule-name").props.value, "MAIL_KEY");
  await type(byId(renderer, "rule-domains"), "api.example.com");
  await press(renderer, "POST");
  await submitRule(renderer);
  assert.ok(textOf(ruleForm(renderer)).includes("Add an allowed path"));
  assert.equal(posted.length, 0);
  const paths = renderer.root.findByProps({ "aria-label": "Allowed paths" });
  await type(paths, "v1/send");
  await submitRule(renderer);
  assert.ok(textOf(ruleForm(renderer)).includes("Start each path with /"));
  await type(paths, "/v1/send\n!/v1/send/all\n");
  await submitRule(renderer);
  assert.ok(textOf(ruleForm(renderer)).includes("That website is not allowed"));
  await submitRule(renderer);
  assert.deepEqual(posted[1], {
    alias: "MAIL_KEY",
    description: "",
    allowedDomains: ["api.example.com"],
    allowedMethods: ["GET", "POST"],
    pathPatterns: ["/v1/send", "!/v1/send/all"],
    injectionType: "bearer",
    secretId: "ref-mail",
    connectionId: "c1",
  });
});
