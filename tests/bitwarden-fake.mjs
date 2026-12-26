/** A synthetic Bitwarden Secrets Manager: identity, projects and secrets. No network. */
import {
  createCipheriv,
  createDecipheriv,
  createHmac,
  randomBytes,
  randomUUID,
} from "node:crypto";

const seed = randomBytes(16);
const hmac = (key, data) => createHmac("sha256", key).update(data).digest();
function tokenKey() {
  const prk = hmac("bitwarden-accesstoken", seed);
  const info = Buffer.from("sm-access-token");
  const first = hmac(prk, Buffer.concat([info, Buffer.from([1])]));
  const second = hmac(prk, Buffer.concat([first, info, Buffer.from([2])]));
  return Buffer.concat([first, second]);
}

export const ACCESS_TOKEN =
  "0.ec2c1d46-6a4b-4751-a310-af9601317f2d.synthetic-client-secret:" +
  seed.toString("base64");

export function encrypt(value, key) {
  const iv = randomBytes(16);
  const cipher = createCipheriv("aes-256-cbc", key.subarray(0, 32), iv);
  const data = Buffer.concat([cipher.update(value, "utf8"), cipher.final()]);
  const mac = hmac(key.subarray(32), Buffer.concat([iv, data]));
  return (
    "2." + [iv, data, mac].map((part) => part.toString("base64")).join("|")
  );
}
export function decrypt(value, key) {
  const [iv, data] = value
    .slice(2)
    .split("|")
    .map((part) => Buffer.from(part, "base64"));
  const cipher = createDecipheriv("aes-256-cbc", key.subarray(0, 32), iv);
  return Buffer.concat([cipher.update(data), cipher.final()]).toString();
}

/**
 * `names` are the projects the machine account sees. `refuse` answers `status` to "sign-in",
 * "project" or "secret"; `noData` answers a project list without its `data`; `raceFirstLists` holds the first two project lists until both arrived.
 */
export function fakeBitwarden({
  names = [],
  history = true,
  write = true,
  refuse,
  status = 400,
  down = false,
  secretId = randomUUID(),
  raceFirstLists = false,
  losesReadBack = false,
  noData = false,
} = {}) {
  const org = randomUUID();
  const key = randomBytes(64);
  let clock = Date.UTC(2026, 0, 1);
  const project = (name) => ({
    id: randomUUID(),
    organizationId: org,
    name: encrypt(name, key),
    creationDate: new Date(++clock).toISOString(),
    read: true,
    write,
  });
  const revision = () => new Date(++clock).toISOString();
  function store(id, input) {
    const secret = { id, organizationId: org, write, versions: [] };
    replace(secret, input);
    state.secrets.push(secret);
    return secret;
  }
  function replace(secret, input) {
    Object.assign(secret, {
      key: input.key,
      value: input.value,
      note: input.note,
      projectIds: input.projectIds ?? [],
      revisionDate: revision(),
      plain: {
        key: decrypt(input.key, key),
        value: decrypt(input.value, key),
        note: decrypt(input.note, key),
      },
    });
    if (history) {
      secret.versions.push({ secretId: secret.id, value: secret.value });
      if (secret.versions.length > 10) secret.versions.shift();
    }
  }
  const state = {
    projects: names.map(project),
    seed: (name, value, note = "") =>
      store(secretId, {
        key: encrypt(name, key),
        value: encrypt(value, key),
        note: encrypt(note, key),
        projectIds: state.projects.slice(0, 1).map((p) => p.id),
      }),
    edit: (secret, value) =>
      replace(secret, { ...secret, value: encrypt(value, key) }),
    secrets: [],
    requests: [],
    names: () => state.projects.map((item) => decrypt(item.name, key)),
    fetch: undefined,
  };
  const waiting = [];
  let lists = 0;
  const jwt =
    "e30." +
    Buffer.from(JSON.stringify({ organization: org })).toString("base64url") +
    ".synthetic";

  state.fetch = async (url, init = {}) => {
    const method = init.method ?? "GET";
    const body = init.body === undefined ? "" : String(init.body);
    const { pathname } = new URL(url);
    state.requests.push({ method, url: String(url), body });
    if (down) throw new TypeError("offline");
    const no = () => new Response("synthetic refusal", { status });
    if (pathname.endsWith("/connect/token")) {
      if (refuse === "sign-in") return no();
      return Response.json({
        access_token: jwt,
        encrypted_payload: encrypt(
          JSON.stringify({ encryptionKey: key.toString("base64") }),
          tokenKey(),
        ),
      });
    }
    if (pathname.endsWith(`/organizations/${org}/projects`)) {
      if (method === "POST") {
        if (refuse === "project") return no();
        const made = project(decrypt(JSON.parse(body).name, key));
        state.projects.push(made);
        return Response.json(made);
      }
      const seen = noData ? {} : { data: [...state.projects] };
      if (raceFirstLists && ++lists <= 2)
        await new Promise((resolve) => {
          waiting.push(resolve);
          if (waiting.length === 2) waiting.forEach((go) => go());
        });
      return Response.json(seen);
    }
    if (pathname.endsWith(`/organizations/${org}/secrets`)) {
      if (refuse === "secret") return no();
      const input = JSON.parse(body);
      const id = state.secrets.length ? randomUUID() : secretId;
      store(id, input);
      return Response.json({ id, organizationId: org, ...input });
    }
    const found = state.secrets.find(
      (item) =>
        pathname.endsWith("/secrets/" + item.id) ||
        pathname.endsWith("/secrets/" + item.id + "/versions"),
    );
    if (found && pathname.endsWith("/versions"))
      return history
        ? Response.json({ data: found.versions })
        : new Response(null, { status: 404 });
    if (found && method === "PUT") {
      if (!found.write) return new Response(null, { status: 404 });
      if (refuse === "update") return no();
      replace(found, JSON.parse(body));
    }
    if (found && !losesReadBack) {
      const { plain, versions, projectIds, ...secret } = found;
      return Response.json({
        ...secret,
        projects: projectIds.map((id) => ({ id })),
      });
    }
    return new Response("not found", { status: 404 });
  };
  return state;
}
