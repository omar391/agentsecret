import { spawnSync } from "node:child_process";
import { randomBytes } from "node:crypto";
import { connect } from "node:net";
import { parseArgs } from "node:util";
import { uuid } from "./worker";
import { CONTROL_SOCKET } from "./paths";

/** One request to the running daemon. Errors are its short codes. */
export function callDaemon(
  command: string,
  input: Record<string, unknown> = {},
  path = CONTROL_SOCKET,
  patienceMs = 40_000,
  signal?: AbortSignal,
  sent?: () => void,
): Promise<unknown> {
  return new Promise((resolve, reject) => {
    let text = "";
    const socket = connect({ path, signal }, () =>
      socket.write(`${JSON.stringify({ ...input, command })}\n`, (error) => {
        if (!error) sent?.();
      }),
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

export async function deposit(args: string[], socket = CONTROL_SOCKET) {
  return workerCommand(args, socket, "deposit");
}

export async function deploy(args: string[], socket = CONTROL_SOCKET) {
  return workerCommand(args, socket, "deploy");
}

async function workerCommand(
  args: string[],
  socket: string,
  route: "deposit" | "deploy",
) {
  const deploying = route === "deploy";
  const allowed = deploying
    ? ["--worker", "--folder", "--commit"]
    : ["--worker", "--binding", "--source", "--mode"];
  const invalid = route + "_invalid";
  // Do not repeat unrecognized arguments. They might contain the value.
  const fields: Record<string, string> = {};
  for (let i = 0; i < args.length; i += 2) {
    const option = args[i]!;
    const word = args[i + 1];
    if (!allowed.includes(option) || !word || word.startsWith("-"))
      throw new Error(invalid);
    const key = option.slice(2);
    if (Object.hasOwn(fields, key))
      throw new Error(deploying ? invalid : "one_secret_only");
    fields[key] = word;
  }
  if (!deploying && fields.mode !== "live") throw new Error("live_only");
  if (Object.keys(fields).length !== allowed.length) throw new Error(invalid);
  const { page } = (await callDaemon("status", {}, socket)) as { page: string };
  const ticket = randomBytes(16).toString("hex");
  if (!/^http:\/\/[a-f0-9]{32}\.localhost:\d{1,5}$/.test(page))
    throw new Error(invalid);
  const result = await callDaemon(
    "worker." + route,
    { ...fields, ticket },
    socket,
    deploying ? 410_000 : 340_000,
    undefined,
    () =>
      console.error(
        "Approve within five minutes at " + page + "/" + route + "/" + ticket,
      ),
  ).catch(() => "outcome_unknown");
  if (deploying) {
    const reply = result as { result?: unknown; versionId?: unknown };
    if (reply?.result === "deployed" && uuid(reply.versionId))
      return console.log(
        JSON.stringify({ result: "deployed", versionId: reply.versionId }),
      );
    throw new Error(
      typeof result === "string" &&
        /^(deploy_invalid|deploy_disabled|deploy_refused|independent_build_unavailable|independent_build_mismatch|worker_busy|request_expired|passkey_changed|target_changed|no_passkey|cancelled)$/.test(
          result,
        )
        ? result
        : "outcome_unknown",
    );
  }
  if (result !== "stored") throw new Error(String(result));
  console.log(result);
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

// A lost or unrecognized receipt cannot establish whether Bitwarden saved the key.
const ADD_FAILURES = new Set([
  ...Object.keys(ADD_HELP),
  "add_invalid",
  "add_refused",
  "caller_refused",
  "cancelled",
  "daily_limit_invalid",
  "days_invalid",
  "name_invalid",
  "name_in_use",
  "no_passkey",
  "passkey_changed",
  "provider_unknown",
  "request_expired",
  "secret_value_unusable",
  "target_changed",
  "too_many_requests",
  "too_many_requests_waiting",
  "vault_busy",
  "vault_provider_unavailable",
  "invalid_bitwarden_configuration",
  "invalid_bitwarden_seed",
  "invalid_bitwarden_response",
  "invalid_bitwarden_encrypted_payload",
  "bitwarden_decryption_failed",
  "invalid_vault_response",
]);

/** The control socket carries public choices and one result code. */
export async function add(
  args: string[],
  socket = CONTROL_SOCKET,
  open = (url: string) =>
    spawnSync("/usr/bin/open", [url], { stdio: "ignore" }).status === 0,
  signal?: AbortSignal,
): Promise<void> {
  let values;
  try {
    values = parseArgs({
      args,
      options: {
        name: { type: "string" },
        provider: { type: "string" },
        "per-day": { type: "string" },
        days: { type: "string" },
      },
    }).values;
  } catch {
    // parseArgs can quote a misplaced argument, including a pasted key.
    throw new Error("add_invalid");
  }
  const { name, provider } = values;
  const perDay = Number(values["per-day"]);
  const days = Number(values.days);
  if (!name || !provider || !perDay || !days) throw new Error("add_invalid");
  const { page } = (await callDaemon("status", {}, socket, 4000, signal)) as {
    page: string;
  };
  if (
    typeof page !== "string" ||
    !/^http:\/\/[a-f0-9]{32}\.localhost:\d{1,5}$/.test(page)
  )
    throw new Error("add_invalid");
  const ticket = randomBytes(16).toString("hex");
  const url = page + "/add/" + ticket;
  const result = await callDaemon(
    "secret.add",
    { name, provider, class: "proxy", perDay, days, ticket },
    socket,
    390_000,
    signal,
    () => {
      console.error(
        (open(url) ? "Approval page opened. " : "Open the approval page. ") +
          "Enter the key only there within five minutes: " +
          url,
      );
    },
  ).catch((error: Error) =>
    ADD_FAILURES.has(error.message) ? error.message : "save_outcome_unknown",
  );
  if (result !== "stored") {
    const code =
      typeof result === "string" && ADD_FAILURES.has(result)
        ? result
        : "save_outcome_unknown";
    if (Object.hasOwn(ADD_HELP, code)) console.error(ADD_HELP[code]);
    throw new Error(code);
  }
  console.log(
    "Stored in Bitwarden. Review the separate grant in the browser to allow proxy use.",
  );
}
