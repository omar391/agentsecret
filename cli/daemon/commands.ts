/** `agentsecret daemon ...`: the owner's side of the Mac daemon. */
import { execFileSync } from "node:child_process";
import { existsSync, realpathSync } from "node:fs";
import { connect } from "node:net";
import { createInterface } from "node:readline";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";
import {
  Admin,
  enrol,
  install,
  installedOwner,
  uninstall,
  update,
} from "./admin";
import { adminCommand, checkRunningFrom } from "./bootstrap";
import { CONTROL_SOCKET, PROXY_PORT, ROOT } from "./paths";
import { serve } from "./serve";

export const DAEMON_HELP = `agentsecret daemon install --node <file> --bws <file> [--bws-server <https origin>] [--dry-run]   # macOS: check the pinned programs, then print the one admin command to run
agentsecret daemon update --node <file> --bws <file> [--new-token] [--new-passkey] [--dry-run]   # same, for a new version
agentsecret daemon uninstall [--dry-run] | status
agentsecret daemon grant --name <name> --provider <anthropic|openai|openrouter> --secret <Bitwarden secret ID> --per-day <calls> --days <days>   # opens a request that you approve with Touch ID
agentsecret daemon grants | revoke --name <name> | audit   # value-free`;

const MACHINE_TOKEN = /^0\.[0-9a-f-]{36}\.[A-Za-z0-9]+:[A-Za-z0-9+/]+={0,2}$/;

/** One request to the running daemon. Errors are its short codes. */
export function callDaemon(
  command: string,
  input: Record<string, unknown> = {},
  path = CONTROL_SOCKET,
): Promise<unknown> {
  return new Promise((resolve, reject) => {
    let text = "";
    const socket = connect(path, () =>
      socket.write(`${JSON.stringify({ ...input, command })}\n`),
    );
    socket.setEncoding("utf8").on("data", (chunk: string) => {
      text += chunk;
    });
    socket.setTimeout(40_000, () =>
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
  for (let i = 0; i < 40; i++) {
    try {
      await callDaemon("status");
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

function ownerFromSudo() {
  const uid = Number(process.env.SUDO_UID);
  if (!Number.isInteger(uid) || uid < 501)
    throw new Error("Start this with sudo from your own account.");
  return {
    uid,
    name: execFileSync("/usr/bin/id", ["-un", String(uid)], {
      encoding: "utf8",
    }).trim(),
  };
}

type Options = {
  node?: string;
  bws?: string;
  "bws-server"?: string;
  "dry-run"?: boolean;
  "new-token"?: boolean;
  "new-passkey"?: boolean;
};

function checkedServer(value?: string): string | undefined {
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
  const cli = fileURLToPath(import.meta.url);
  const dry = Boolean(options["dry-run"]);
  if (process.getuid!() !== 0) {
    if (!cli.endsWith(".mjs"))
      throw new Error(
        "Build the CLI first: the daemon runs from the released single file.",
      );
    if (!options.node || !options.bws)
      throw new Error(
        "Pass --node and --bws with the official programs named in docs/mac-daemon.md.",
      );
    const files = {
      node: realpathSync(options.node),
      cli: realpathSync(cli),
      bws: realpathSync(options.bws),
    };
    const flags = [
      action,
      ...(bwsServer ? ["--bws-server", bwsServer] : []),
      ...(options["new-token"] ? ["--new-token"] : []),
      ...(options["new-passkey"] ? ["--new-passkey"] : []),
    ];
    const command = adminCommand(files, flags);
    if (dry) {
      const admin = new Admin(true);
      const from = "<root-only folder>";
      if (action === "install")
        install(admin, {
          from,
          token: "",
          bwsServer,
          owner: {
            uid: process.getuid!(),
            name: execFileSync("/usr/bin/id", ["-un"], {
              encoding: "utf8",
            }).trim(),
          },
        });
      else
        update(admin, {
          from,
          token: options["new-token"] ? "(hidden)" : undefined,
        });
      console.log("Dry run: nothing changed.\n");
    }
    console.log(
      `Compare the cli.mjs hash below with the published release. Then run this in your own terminal:\n\n${command}\n\nWhen it is done, run: sudo -k`,
    );
    return;
  }

  const from = checkRunningFrom({ node: process.execPath, cli });
  process.umask(0o027);
  const admin = new Admin(false);
  if (action === "install") {
    const owner = ownerFromSudo();
    install(admin, {
      from,
      owner,
      bwsServer,
      token: await readToken(readHidden),
    });
  } else {
    if (ownerFromSudo().uid !== installedOwner())
      throw new Error("Another account installed the daemon.");
    update(admin, {
      from,
      token: options["new-token"] ? await readToken(readHidden) : undefined,
    });
  }
  await waitForDaemon();
  if (action === "install" || options["new-passkey"]) {
    if (options["new-passkey"])
      console.log("A new passkey ends every existing grant.");
    if (!(await enrol(ask, console.log))) {
      console.log(
        "No passkey was stored. Run daemon update --new-passkey to try again.",
      );
      return;
    }
  }
  console.log("Done.");
}

function remove(options: Options): void {
  const dry = Boolean(options["dry-run"]);
  if (dry) {
    uninstall(new Admin(true));
    console.log("Dry run: nothing changed.");
    return;
  }
  const installed = `${ROOT}/app/cli.mjs`;
  if (process.getuid!() !== 0) {
    console.log(
      `Run this in your own terminal:\n\n/usr/bin/sudo ${ROOT}/bin/node ${installed} daemon uninstall`,
    );
    return;
  }
  if (
    realpathSync(fileURLToPath(import.meta.url)) !== installed ||
    process.execPath !== `${ROOT}/bin/node`
  )
    throw new Error(
      "Refusing to run as root from here. Run `agentsecret daemon uninstall` without sudo; it prints the command to use.",
    );
  uninstall(new Admin(false));
}

async function grant(
  values: Record<string, string | boolean | undefined>,
): Promise<void> {
  const { name, provider, secret } = values;
  const request = {
    name,
    kind: "ai-key",
    fields: { provider, secretId: secret },
    perDay: Number(values["per-day"]),
    days: Number(values.days),
  };
  const { id, text, url } = (await callDaemon("grant.propose", request)) as {
    id: string;
    text: string;
    url: string;
  };
  console.log(`${text}\n\nApprove it within 5 minutes: ${url}`);
  for (;;) {
    await pause(1000);
    const { state } = (await callDaemon("grant.state", { id })) as {
      state: string;
    };
    if (state === "approved") break;
  }
  console.log(
    `Approved. Base URL: http://127.0.0.1:${PROXY_PORT}  API key: the content of ${ROOT}/client/${name}`,
  );
}

export async function runDaemonCommand(
  args: string[],
  readHidden: () => Promise<string>,
): Promise<void> {
  const [action, ...rest] = args;
  const flag = { type: "boolean" } as const,
    word = { type: "string" } as const;
  const parse = <T extends Record<string, { type: "string" | "boolean" }>>(
    options: T,
  ) => parseArgs({ args: rest, options, strict: true }).values;
  switch (action) {
    case "install":
      return change(
        "install",
        parse({ node: word, bws: word, "bws-server": word, "dry-run": flag }),
        readHidden,
      );
    case "update":
      return change(
        "update",
        parse({
          node: word,
          bws: word,
          "dry-run": flag,
          "new-token": flag,
          "new-passkey": flag,
        }),
        readHidden,
      );
    case "uninstall":
      return remove(parse({ "dry-run": flag }));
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
