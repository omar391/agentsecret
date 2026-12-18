import assert from "node:assert/strict";
import { DatabaseSync } from "node:sqlite";
import { test } from "node:test";
import { SignJWT, exportJWK, generateKeyPair } from "jose";
import "tsx/esm";

const { federate } = await import("../src/security/oidc.ts");
const { signProof } = await import("../protocol/dpop.ts");
const { AuthorityKernel } = await import("../src/state/authority-kernel.ts");
const { SqliteAuthorityStorage } =
  await import("../src/server/authority-storage.ts");

const github = "https://token.actions.githubusercontent.com";
const gitlab = "https://gitlab.com";
const audience = "https://broker.example.test";
const url = audience + "/oauth/token/oidc";
const canary = "SYNTHETIC_ASSERTION_CANARY";
const time = 1800000000;
const signer = await generateKeyPair("RS256");
const other = await generateKeyPair("RS256");
const proofKey = await generateKeyPair("ES256");
const key = {
  ...(await exportJWK(signer.publicKey)),
  kid: "test",
  alg: "RS256",
};
const rule = {
  issuer: github,
  audience,
  tenant: "default",
  ref: "refs/heads/main",
  repositoryOwnerId: "100",
  repositoryId: "200",
  jobWorkflowRef: "org/hub/.github/workflows/release.yml@refs/tags/v1",
  jobWorkflowSha: "a".repeat(40),
  runnerEnvironment: "github-hosted",
  eventNames: ["push", "workflow_dispatch"],
  aliases: ["release"],
  scopes: ["secrets:proxy"],
};
const claims = {
  iss: github,
  aud: audience,
  sub: "repo:org/project:ref:refs/heads/main",
  repository_owner_id: "100",
  repository_id: "200",
  job_workflow_ref: rule.jobWorkflowRef,
  job_workflow_sha: rule.jobWorkflowSha,
  runner_environment: "github-hosted",
  event_name: "push",
  ref: rule.ref,
  private_fixture: canary,
};

function fixture(t, respond = () => Response.json({ keys: [key] })) {
  t.mock.timers.enable({ apis: ["Date"], now: time * 1000 });
  const db = new DatabaseSync(":memory:");
  const work = [];
  t.after(async () => {
    await Promise.all(work);
    db.close();
  });
  const env = {
    PUBLIC_ORIGIN: audience,
    SECURITY: { getByName: () => kernel },
  };
  const kernel = new AuthorityKernel({
    env,
    instanceName: "default",
    storage: new SqliteAuthorityStorage(db),
    background: (task) => work.push(task),
  });
  const calls = [];
  const transport = async (endpoint, init) => {
    calls.push(endpoint);
    if (
      init.redirect !== "manual" ||
      !init.signal ||
      init.headers.has("Authorization")
    )
      throw new Error("invalid JWKS fetch");
    return respond(calls.length);
  };
  let sequence = 0;
  async function sign(changes = {}, pair = signer, kid = key.kid) {
    const now = Math.floor(Date.now() / 1000);
    return new SignJWT({
      ...claims,
      iat: now,
      exp: now + 120,
      jti: String(++sequence),
      ...changes,
    })
      .setProtectedHeader({ alg: "RS256", kid })
      .sign(pair.privateKey);
  }
  async function exchange(token, rules = [rule]) {
    const request = new Request(url, {
      method: "POST",
      headers: {
        DPoP: await signProof(proofKey, "POST", url),
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ oidc_token: token }),
    });
    const response = await federate(
      request,
      {
        ...env,
        WORKLOAD_TRUST: JSON.stringify(rules),
      },
      transport,
    );
    const text = await response.text();
    assert.ok(
      !text.includes(canary) && !text.includes(token),
      "assertion leaked in response",
    );
    const result = JSON.parse(text);
    assert.equal(result.token_type, "DPoP");
    assert.equal(result.scope, "secrets:proxy");
    return result.expires_in;
  }
  async function deny(
    token,
    code = "ambiguous_workload_trust",
    rules = [rule],
  ) {
    await assert.rejects(exchange(token, rules), (error) => {
      const output = String(error) + JSON.stringify(error);
      assert.ok(
        !output.includes(canary) && !output.includes(token),
        "assertion leaked in error",
      );
      assert.equal(error.code, code);
      return true;
    });
  }
  return { calls, sign, exchange, deny, db };
}

for (const [reason, change] of Object.entries({
  fork: { repository_id: "201" },
  "other owner": { repository_owner_id: "101" },
  "wrong ref": { ref: "refs/heads/feature" },
  "second workflow": {
    job_workflow_ref: "org/hub/.github/workflows/build.yml@refs/tags/v1",
  },
  "wrong workflow SHA": { job_workflow_sha: "b".repeat(40) },
  "missing workflow SHA": { job_workflow_sha: undefined },
  "self-hosted runner": { runner_environment: "self-hosted" },
  "missing runner": { runner_environment: undefined },
  "pull request": { event_name: "pull_request" },
  "untyped repository": { repository_id: 200 },
})) {
  test("signed assertion refused for " + reason, async (t) => {
    const f = fixture(t);
    await f.deny(await f.sign(change));
    assert.equal(f.db.prepare("SELECT count(*) AS n FROM records").get().n, 0);
  });
}

test("select exactly one verified rule, independent of order, and bind the assertion lifetime", async (t) => {
  const f = fixture(t);
  const dispatch = { ...rule, eventNames: ["workflow_dispatch"] };
  const push = { ...rule, eventName: "push" };
  await f.deny(await f.sign(), "ambiguous_workload_trust", [rule, push]);
  await f.deny(await f.sign(), "ambiguous_workload_trust", [dispatch]);
  await f.deny(await f.sign(), "ambiguous_workload_trust", [
    { ...rule, subject: "other" },
  ]);
  assert.equal(await f.exchange(await f.sign(), [dispatch, push]), 120);
  assert.equal(
    await f.exchange(await f.sign({ event_name: "workflow_dispatch" }), [
      push,
      dispatch,
    ]),
    120,
  );
  assert.deepEqual(f.calls, [github + "/.well-known/jwks"]);
});

test("literal claim names pin GitHub rules and missing or conflicting pins fail closed", async (t) => {
  const f = fixture(t);
  const {
    repositoryId,
    repositoryOwnerId,
    jobWorkflowSha,
    jobWorkflowRef,
    eventNames,
    runnerEnvironment,
    ...base
  } = rule;
  const literal = {
    ...base,
    repository_id: repositoryId,
    repository_owner_id: repositoryOwnerId,
    job_workflow_sha: jobWorkflowSha,
    job_workflow_ref: jobWorkflowRef,
    event_name: "push",
    runner_environment: runnerEnvironment,
  };
  assert.equal(await f.exchange(await f.sign(), [literal]), 120);
  await f.deny(
    await f.sign({ event_name: "workflow_dispatch" }),
    "ambiguous_workload_trust",
    [literal],
  );
  await f.deny(await f.sign(), "ambiguous_workload_trust", [
    { ...literal, repositoryId: "201" },
  ]);
  await f.deny(await f.sign(), "ambiguous_workload_trust", [
    { ...literal, job_workflow_sha: undefined },
  ]);
});

test("issuer is allowlisted, audience and signature are verified before rule selection", async (t) => {
  const f = fixture(t);
  await f.deny(await f.sign({ iss: "https://untrusted.example.test" }));
  await f.deny(await f.sign(), "ambiguous_workload_trust", [
    { ...rule, audience: "other" },
  ]);
  assert.deepEqual(f.calls, []);
  await f.deny(await f.sign({ aud: "other" }), "invalid_assertion");
  await f.deny(await f.sign({}, other), "invalid_assertion", [rule, rule]);
  assert.equal(f.calls.length, 1);
});

test("GitHub release sessions cannot acquire read or write scopes", async (t) => {
  const f = fixture(t);
  for (const extra of ["secrets:read", "secrets:write"]) {
    await f.deny(await f.sign(), "invalid_workload_trust", [
      { ...rule, scopes: [...rule.scopes, extra] },
    ]);
  }
});

test("five seconds of clock skew never extend an expired assertion", async (t) => {
  const f = fixture(t);
  assert.equal(
    await f.exchange(await f.sign({ iat: time + 5, nbf: time + 5 })),
    120,
  );
  await f.deny(await f.sign({ nbf: time + 6 }), "invalid_assertion");
  await f.deny(await f.sign({ iat: time - 906 }), "invalid_assertion");
  await f.deny(await f.sign({ exp: time - 1 }), "expired_assertion");
  await f.deny(await f.sign({ exp: time - 6 }), "invalid_assertion");
});

test("the authority rejects replay even with fresh DPoP, and stores no assertion", async (t) => {
  const f = fixture(t);
  const token = await f.sign();
  assert.equal(await f.exchange(token), 120);
  await f.deny(token, "assertion_replayed");
  await f.deny(token + "==", "invalid_assertion");
  const stored = f.db
    .prepare("SELECT value FROM records WHERE key LIKE 'session:%'")
    .get().value;
  assert.equal(JSON.parse(stored).workloadRuleMatched, true);
  assert.equal(JSON.parse(stored).workloadIssuer, github);
  const records = JSON.stringify(f.db.prepare("SELECT * FROM records").all());
  assert.ok(
    !records.includes(canary) && !records.includes(token),
    "assertion persisted",
  );
});

const gitlabRule = {
  issuer: gitlab,
  subject: "project_path:org/project:ref_type:branch:ref:main",
  ref: "main",
  project_id: "300",
  tenant: "default",
  audience,
  scopes: rule.scopes,
  aliases: [],
};
const gitlabClaims = {
  iss: gitlab,
  sub: gitlabRule.subject,
  ref: gitlabRule.ref,
  project_id: gitlabRule.project_id,
  ref_protected: "true",
};

test("GitLab requires a protected ref, subject and unambiguous project pin", async (t) => {
  const f = fixture(t);
  for (const change of [
    { ref_protected: "false" },
    { ref_protected: true },
    { ref_protected: undefined },
    { project_id: "301" },
    { project_id: undefined },
  ])
    await f.deny(await f.sign({ ...gitlabClaims, ...change }), undefined, [
      gitlabRule,
    ]);
  for (const change of [
    { subject: undefined },
    { project_id: undefined },
    { projectId: "301" },
  ])
    await f.deny(await f.sign(gitlabClaims), undefined, [
      { ...gitlabRule, ...change },
    ]);
  assert.equal(f.db.prepare("SELECT count(*) AS n FROM records").get().n, 0);
  await f.exchange(await f.sign(gitlabClaims), [
    { ...gitlabRule, project_id: undefined, projectId: "300" },
  ]);
  const stored = f.db
    .prepare("SELECT value FROM records WHERE key LIKE 'session:%'")
    .get().value;
  assert.ok(!stored.includes(canary));
  assert.equal(JSON.parse(stored).workloadRuleMatched, true);
  assert.equal(JSON.parse(stored).workloadIssuer, gitlab);
});

test("GitLab sessions are restricted to proxy scope alone", async (t) => {
  const f = fixture(t);
  for (const extra of ["secrets:read", "secrets:write"])
    for (const scopes of [[extra], [...rule.scopes, extra]])
      await f.deny(await f.sign(gitlabClaims), "invalid_workload_trust", [
        { ...gitlabRule, scopes },
      ]);
  assert.equal(f.db.prepare("SELECT count(*) AS n FROM records").get().n, 0);
});

test("JWKS retries a transient failure, caches by issuer, and expires after five minutes", async (t) => {
  const f = fixture(t, (attempt) =>
    attempt === 1
      ? new Response(canary, { status: 503 })
      : Response.json({ keys: [key] }),
  );
  await f.exchange(await f.sign());
  assert.equal(f.calls.length, 2);
  t.mock.timers.tick(299999);
  await f.exchange(await f.sign());
  assert.equal(f.calls.length, 2);
  t.mock.timers.tick(1);
  await f.exchange(await f.sign());
  await f.exchange(await f.sign(gitlabClaims), [gitlabRule]);
  assert.deepEqual(f.calls, [
    ...Array(3).fill(github + "/.well-known/jwks"),
    gitlab + "/oauth/discovery/keys",
  ]);
});

test("JWKS retries are bounded, failed loads are never cached and provider errors are private", async (t) => {
  const f = fixture(t, (attempt) => {
    if (attempt <= 2) throw new Error(canary);
    if (attempt === 3) return new Response(canary, { status: 302 });
    return Response.json({ keys: [key] });
  });
  await f.deny(await f.sign(), "workload_keys_unavailable");
  assert.equal(f.calls.length, 2);
  await f.deny(await f.sign(), "workload_keys_unavailable");
  assert.equal(f.calls.length, 3);
  await f.exchange(await f.sign());
  assert.equal(f.calls.length, 4);
});

test("unknown signing keys refresh after cooldown without accepting stale keys", async (t) => {
  const next = {
    ...(await exportJWK(other.publicKey)),
    kid: "next",
    alg: "RS256",
  };
  const f = fixture(t, (attempt) =>
    Response.json({ keys: [attempt === 1 ? key : next] }),
  );
  await f.exchange(await f.sign());
  await f.deny(await f.sign({}, other, next.kid), "invalid_assertion");
  assert.equal(f.calls.length, 1);
  t.mock.timers.tick(30000);
  await f.exchange(await f.sign({}, other, next.kid));
  await f.deny(await f.sign(), "invalid_assertion");
  assert.equal(f.calls.length, 2);
});
