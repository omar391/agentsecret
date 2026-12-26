/** `agentsecret daemon ...`: the owner's side of the Mac daemon. */
import { existsSync, lstatSync, realpathSync } from "node:fs";
import { connect } from "node:net";
import { createInterface } from "node:readline";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";
import { readSecretPipe } from "../secret-io";
import {
  Admin,
  checkFree,
  enrol,
  install,
  ownerAccount,
  summary,
} from "./admin";
import { adminCommand, checkRunningFrom, hashesIn, SUDO } from "./bootstrap";
import { readSettings } from "./config";
import { readPasskey } from "./enrolment";
import { CONTROL_SOCKET, PROXY_PORT, ROOT } from "./paths";
import { serve } from "./serve";
import { setup } from "./setup";
import { uninstall } from "./uninstall";
import { portFacts, portsStayHeld, update } from "./update";

export const DAEMON_HELP = `agentsecret daemon setup --files <folder> [--owner <account>] [--bws-server <https origin>]   # macOS, in a terminal: check the files, then install and create the passkey, asking for your password
agentsecret daemon add --name <name> --provider <anthropic|openai|openrouter> --per-day <calls> --days <days>   # hidden prompt for the key; stores it in Bitwarden and asks you to approve its use
agentsecret daemon install --files <folder> --owner <account> [--bws-server <https origin>] [--dry-run]   # macOS: check node, bws and cli.mjs in that folder, then print the one admin command; it may run from another admin account
agentsecret daemon update --files <folder> [--new-token] [--new-passkey] [--dry-run]   # same, for a new version
agentsecret daemon uninstall [--files <folder>] [--dry-run] | status
agentsecret daemon grant --name <name> --provider <anthropic|openai|openrouter> --secret <Bitwarden secret ID> --per-day <calls> --days <days>   # opens a request that you approve with Touch ID
agentsecret daemon grant-update --name <name> --secret <Bitwarden secret ID> --per-day <1-10> --days <1-90>   # approve replacing one existing value with Touch ID
agentsecret daemon update-secret --name <name>   # read the replacement from stdin or a hidden terminal prompt
agentsecret daemon grants | revoke --name <name> | audit   # value-free`;

const MACHINE_TOKEN = /^0\.[0-9a-f-]{36}\.[A-Za-z0-9]+:[A-Za-z0-9+/]+={0,2}$/;

/** One request to the running daemon. Errors are its short codes. */
export function callDaemon(
  command: string,
  input: Record<string, unknown> = {},
  path = CONTROL_SOCKET,
  patienceMs = 40_000,
): Promise<unknown> {
  return new Promise((resolve, reject) => {
    let text = "";
    const socket = connect(path, () =>
      socket.write(`${JSON.stringify({ ...input, command })}\n`),
    );
    socket.setEncoding("utf8").on("data", (chunk: string) => {
      text += chunk;
    });
    socket.setTimeout(patienceMs, () =>
      socket.destroy(new Error("daemon_timeout")),
    );
    socket.on("error", (error: NodeJS.ErrnoException) =>
      reject(new Error(error.code ? "daemon_not_running" : error.message)),
    );
    socket.on("close", () => {
      try {
        const reply = JSON.parse(text) as { ok?: unknown; error?: string };
        if (reply.error) reject(new Error(reply.error));
        else resolve(reply.ok);
      } catch {
        reject(new Error("daemon_no_reply"));
      }
    });
  });
}

const show = (value: unknown) => console.log(JSON.stringify(value, null, 2));
const pause = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));

async function waitForDaemon(): Promise<void> {
  // launchd accepts the connection even while the daemon is down, so limit each try.
  for (const end = Date.now() + 40_000; Date.now() < end;) {
    try {
      await callDaemon("status", {}, CONTROL_SOCKET, 4000);
      return;
    } catch {
      await pause(500);
    }
  }
  throw new Error(
    `The service did not answer. Its log is ${ROOT}/state/daemon.log (admin rights needed).`,
  );
}

function ask(question: string): Promise<string> {
  const prompt = createInterface({
    input: process.stdin,
    output: process.stderr,
  });
  return new Promise((resolve) => {
    prompt.on("close", () => resolve(""));
    prompt.question(question, (answer) => {
      resolve(answer);
      prompt.close();
    });
  });
}

type Options = {
  files?: string;
  owner?: string;
  "bws-server"?: string;
  "dry-run"?: boolean;
  "new-token"?: boolean;
  "new-passkey"?: boolean;
};

export function checkedServer(value?: string): string | undefined {
  if (value === undefined) return undefined;
  const url = new URL(value);
  if (url.protocol !== "https:" || url.origin !== value.replace(/\/$/, ""))
    throw new Error("--bws-server must be an https origin.");
  return url.origin;
}

async function readToken(readHidden: () => Promise<string>): Promise<string> {
  console.error(
    "Paste the Bitwarden Secrets Manager machine-account token. It is not shown or put in any command.",
  );
  const token = (await readHidden()).trim();
  if (!MACHINE_TOKEN.test(token))
    throw new Error(
      "That is not a machine-account access token. Nothing was changed.",
    );
  return token;
}

async function change(
  action: "install" | "update",
  options: Options,
  readHidden: () => Promise<string>,
): Promise<void> {
  if (process.platform !== "darwin" || process.arch !== "arm64")
    throw new Error("The daemon supports Macs with Apple silicon only.");
  const bwsServer = checkedServer(options["bws-server"]);
  const owner = action === "install" ? ownerAccount(options.owner) : undefined;
  if (process.getuid!() !== 0) {
    if (options["dry-run"]) {
      const admin = new Admin(true);
      const from = "<root-only folder>";
      if (owner) install(admin, { from, owner, bwsServer, token: "" });
      else
        for (const held of [true, false]) {
          console.log(held ? "If the ports stay open:" : "\nIf not:");
          const settings = { ownerUid: 0, ownerName: "" };
          update(admin, { from, settings, held, gid: 0 });
        }
      console.log("Dry run: nothing changed.\n");
    }
    printAdminCommand(options.files, [
      action,
      ...(owner ? ["--owner", owner.name] : []),
      ...(bwsServer ? ["--bws-server", bwsServer] : []),
      ...(options["new-token"] ? ["--new-token"] : []),
      ...(options["new-passkey"] ? ["--new-passkey"] : []),
    ]);
    return;
  }

  const from = checkRunningFrom(running());
  process.umask(0o027);
  const admin = new Admin(false);
  let needsPasskey = true;
  if (owner) {
    checkFree();
    summary(owner, bwsServer, hashesIn(from)).forEach((line) =>
      console.log(line),
    );
    const token = await readToken(readHidden);
    try {
      install(admin, { from, owner, bwsServer, token });
    } catch (error) {
      console.error(
        "The install stopped part-way. To remove it, run `daemon uninstall --files <folder>` without sudo and use the command it prints.",
      );
      throw error;
    }
  } else {
    const settings = readSettings(`${ROOT}/config`);
    const account = { uid: settings.ownerUid, name: settings.ownerName };
    summary(account, settings.bwsServer, hashesIn(from)).forEach((line) =>
      console.log(line),
    );
    const token = options["new-token"]
      ? await readToken(readHidden)
      : undefined;
    const answering = await callDaemon("status", {}, CONTROL_SOCKET, 5000).then(
      () => true,
      () => false,
    );
    const held = portsStayHeld(settings, portFacts(answering));
    const { gid } = lstatSync(`${ROOT}/config`);
    update(admin, { from, token, settings, held, gid });
    needsPasskey =
      Boolean(options["new-passkey"]) || !readPasskey(`${ROOT}/config`);
  }
  await waitForDaemon();
  if (needsPasskey) {
    if (!owner) console.log("The new passkey ends every existing grant.");
    if (!(await enrol(ask, console.log))) {
      console.log(
        "No passkey was stored. Run daemon update --new-passkey to try again.",
      );
      return;
    }
  }
  console.log("Done.");
}

const running = () => ({
  node: process.execPath,
  cli: fileURLToPath(import.meta.url),
});

function printAdminCommand(files: string | undefined, args: string[]): void {
  if (!files)
    throw new Error(
      "Pass --files <folder> with node, bws and cli.mjs, as docs/mac-daemon.md describes.",
    );
  console.log(
    `Compare every character with the command in docs/mac-daemon.md of the published release, or start from that copy:\n\n${adminCommand(realpathSync(files), args)}`,
  );
}

function remove(options: Options): void {
  const node = `${ROOT}/bin/node`;
  const cli = `${ROOT}/app/cli.mjs`;
  if (options["dry-run"]) {
    uninstall(new Admin(true));
    console.log("Dry run: nothing changed.");
  } else if (process.getuid!() !== 0) {
    // After a half-finished install its own programs may be missing; checked copies do the work then.
    if (options.files || !existsSync(node) || !existsSync(cli))
      printAdminCommand(options.files, ["uninstall"]);
    else
      console.log(
        `Run this in your own terminal:\n\n${SUDO} ${node} ${cli} daemon uninstall`,
      );
  } else {
    const self = running();
    if (self.node !== node || self.cli !== cli) checkRunningFrom(self);
    uninstall(new Admin(false));
  }
}

type Values = Record<string, string | boolean | undefined>;

export function proxyWarning(env: NodeJS.ProcessEnv): string | undefined {
  const proxies = ["HTTP_PROXY", "http_proxy"].filter((name) => env[name]);
  if (!proxies.length) return;
  const exceptions = [env.NO_PROXY, env.no_proxy].filter(
    (value) => value !== undefined,
  );
  if (
    exceptions.length &&
    exceptions.every((list) =>
      list.split(",").some((host) => host.trim() === "127.0.0.1"),
    )
  )
    return;
  return `Warning: ${proxies.join(" and ")} may send your local token and request to a proxy. Set NO_PROXY and no_proxy to 127.0.0.1,localhost.`;
}

async function grant(
  values: Values,
  socket = CONTROL_SOCKET,
  kind: "ai-key" | "update" = "ai-key",
): Promise<void> {
  const warning = kind === "ai-key" && proxyWarning(process.env);
  if (warning) console.error(warning);
  const { name, provider, secret } = values;
  const request = {
    name,
    kind,
    fields: { provider, secretId: secret },
    perDay: Number(values["per-day"]),
    days: Number(values.days),
  };
  const { id, text, url } = (await callDaemon(
    "grant.propose",
    request,
    socket,
  )) as {
    id: string;
    text: string;
    url: string;
  };
  console.log(`${text}\n\nApprove it within 5 minutes: ${url}`);
  for (;;) {
    await pause(1000);
    const { state } = (await callDaemon("grant.state", { id }, socket)) as {
      state: string;
    };
    if (state === "approved") break;
  }
  if (kind === "update") return console.log("Approved.");
  console.log(
    `Approved. Base URL: http://127.0.0.1:${PROXY_PORT}  API key: the content of ${ROOT}/client/${name}`,
  );
}

/** What to do about the daemon's short codes from `secret.add`. */
const ADD_HELP: Record<string, string> = {
  vault_account_read_only:
    'The machine account may only read its project. In Bitwarden, give it "Can read, write" on that project, or create the secret there yourself and use `daemon grant --secret`.',
  vault_write_refused:
    'Bitwarden refused the new secret. Check that the machine account has "Can read, write" on the project and that your plan has room.',
  vault_token_rejected:
    "Bitwarden refused the machine-account token. Replace it with `daemon update --new-token`.",
  bitwarden_project_create_rejected:
    'Bitwarden refused to create the project "agentsecret"; your plan may be at its project limit. Give the machine account "Can read, write" on a project named "agentsecret", or leave it only one project that it may write.',
  save_outcome_unknown:
    "Bitwarden may or may not hold the secret. Look there before you try again.",
};

/** `daemon add`: hidden prompt, create in Bitwarden, then the usual Touch ID grant. */
export async function add(
  values: Values,
  readHidden: () => Promise<string>,
  socket = CONTROL_SOCKET,
): Promise<void> {
  const { name, provider } = values;
  const limits = {
    perDay: Number(values["per-day"]),
    days: Number(values.days),
  };
  if (!name || !provider || !limits.perDay || !limits.days)
    throw new Error(`Usage:\n${DAEMON_HELP}`);
  console.error(`Paste the ${provider} API key. It is not shown.`);
  const value = (await readHidden()).trim();
  let secretId: string;
  try {
    ({ secretId } = (await callDaemon(
      "secret.add",
      { name, provider, value, ...limits },
      socket,
      65_000,
    )) as { secretId: string });
  } catch (error) {
    const help = ADD_HELP[(error as Error).message];
    if (help) console.error(help);
    throw error;
  }
  console.log(`Stored in Bitwarden as secret ${secretId}.`);
  try {
    await grant({ ...values, secret: secretId }, socket);
  } catch (error) {
    console.error(
      `Not approved. The secret stays in Bitwarden. To ask again:\n\nagentsecret daemon grant --name ${name} --provider ${provider} --secret ${secretId} --per-day ${limits.perDay} --days ${limits.days}`,
    );
    throw error;
  }
}

const UPDATE_HELP: Record<string, string> = {
  secret_changed_elsewhere:
    "The secret changed outside this grant. Check it in Bitwarden and request a new grant with daemon grant-update.",
  save_outcome_unknown:
    "Bitwarden may have saved the replacement. Retry with exactly the same value.",
};

export async function runDaemonCommand(
  args: string[],
  readHidden: () => Promise<string>,
  socket = CONTROL_SOCKET,
  input: NodeJS.ReadableStream & { isTTY?: boolean } = process.stdin,
): Promise<void> {
  const [action, ...rest] = args;
  const flag = { type: "boolean" } as const,
    word = { type: "string" } as const;
  const parse = <T extends Record<string, { type: "string" | "boolean" }>>(
    options: T,
  ) => parseArgs({ args: rest, options, strict: true }).values;
  switch (action) {
    case "setup":
      return setup(parse({ files: word, owner: word, "bws-server": word }));
    case "add":
      return add(
        parse({
          name: word,
          provider: word,
          "per-day": word,
          days: word,
        }),
        readHidden,
      );
    case "install":
      return change(
        "install",
        parse({
          files: word,
          owner: word,
          "bws-server": word,
          "dry-run": flag,
        }),
        readHidden,
      );
    case "update":
      return change(
        "update",
        parse({
          files: word,
          "dry-run": flag,
          "new-token": flag,
          "new-passkey": flag,
        }),
        readHidden,
      );
    case "uninstall":
      return remove(parse({ files: word, "dry-run": flag }));
    case "status":
      parse({});
      if (!existsSync(ROOT)) return show({ installed: false });
      return show({
        installed: true,
        ...(await callDaemon("status").then(
          (status) => ({ running: true, ...(status as object) }),
          (error: Error) => ({ running: false, reason: error.message }),
        )),
      });
    case "grant":
      return grant(
        parse({
          name: word,
          provider: word,
          secret: word,
          "per-day": word,
          days: word,
        }),
      );
    case "grant-update":
      return grant(
        parse({ name: word, secret: word, "per-day": word, days: word }),
        socket,
        "update",
      );
    case "update-secret": {
      let name;
      try {
        ({ name } = parse({ name: word }));
      } catch {
        // parseArgs repeats a positional argument, which might be the replacement.
        throw new Error(
          "Usage: agentsecret daemon update-secret --name <name>",
        );
      }
      if (!name) throw new Error("name_invalid");
      const value = input.isTTY
        ? await readHidden()
        : await readSecretPipe(input, { exact: true }).catch(() => {
            throw new Error("secret_value_unusable");
          });
      try {
        return show(
          await callDaemon("secret.update", { name, value }, socket, 65_000),
        );
      } catch (error) {
        const help = UPDATE_HELP[(error as Error).message];
        if (help) console.error(help);
        throw error;
      }
    }
    case "grants":
      parse({});
      return show(await callDaemon("grant.list"));
    case "revoke":
      return show(await callDaemon("grant.revoke", parse({ name: word })));
    case "audit":
      parse({});
      return show(await callDaemon("audit"));
    case "serve":
      return serve();
    default:
      throw new Error(`Usage:\n${DAEMON_HELP}`);
  }
}
