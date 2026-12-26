import { randomBytes } from "node:crypto";
import { connect } from "node:net";
import { CONTROL_SOCKET } from "./paths";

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

export async function deposit(args: string[], socket = CONTROL_SOCKET) {
  // Do not repeat unrecognized arguments. They might contain the value.
  const fields: Record<string, string> = {};
  for (let i = 0; i < args.length; i += 2) {
    const option = args[i]!;
    const word = args[i + 1];
    if (
      !["--worker", "--binding", "--source", "--mode"].includes(option) ||
      !word ||
      word.startsWith("-")
    )
      throw new Error("deposit_invalid");
    const key = option.slice(2);
    if (Object.hasOwn(fields, key)) throw new Error("one_secret_only");
    fields[key] = word;
  }
  if (fields.mode !== "live") throw new Error("live_only");
  if (!fields.worker || !fields.binding || !fields.source)
    throw new Error("deposit_invalid");
  const { page } = (await callDaemon("status", {}, socket)) as { page: string };
  const ticket = randomBytes(16).toString("hex");
  console.error(
    "Approve within five minutes at " + page + "/deposit/" + ticket,
  );
  const result = await callDaemon(
    "worker.deposit",
    { ...fields, ticket },
    socket,
    340_000,
  ).catch(() => "outcome_unknown");
  if (result !== "stored") throw new Error(String(result));
  console.log(result);
}
