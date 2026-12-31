/** Where a released key goes besides a file: a program's environment, or a pickup by key holder. */
import { spawn } from "node:child_process";
import {
  chmodSync,
  lstatSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { constants } from "node:os";
import path from "node:path";
import { calculateJwkThumbprint, exportJWK, type JWK } from "jose";
import { createSigningPair, restoreSigningPair } from "./keys";

const PICKUP_FILE = /^pickup-[A-Za-z0-9_-]{43}\.json$/;
/** Codes last five minutes; a key this old belongs to a pickup nobody finished. */
const STALE_MS = 24 * 3600_000;
const pickupFile = (folder: string, recipient: string) =>
  path.join(folder, `pickup-${recipient}.json`);

/**
 * Make the key a pickup code will be bound to and return its public thumbprint. The private half
 * stays in a 0600 file, not the system keyring: cloud containers often have none, and the key can
 * do nothing except redeem one code within its five minutes.
 */
export async function createPickupKey(folder: string): Promise<string> {
  mkdirSync(folder, { recursive: true, mode: 0o700 });
  chmodSync(folder, 0o700);
  for (const name of readdirSync(folder))
    if (
      PICKUP_FILE.test(name) &&
      Date.now() - lstatSync(path.join(folder, name)).mtimeMs > STALE_MS
    )
      rmSync(path.join(folder, name), { force: true });
  let pair: CryptoKeyPair;
  let recipient: string;
  // The thumbprint is passed back as an option value, which must not look like an option.
  do {
    pair = await createSigningPair();
    recipient = await calculateJwkThumbprint(await exportJWK(pair.publicKey));
  } while (recipient.startsWith("-"));
  writeFileSync(
    pickupFile(folder, recipient),
    JSON.stringify(await exportJWK(pair.privateKey)),
    { mode: 0o600, flag: "wx" },
  );
  return recipient;
}

export async function loadPickupKey(
  folder: string,
  recipient: string,
): Promise<CryptoKeyPair> {
  const file = pickupFile(folder, recipient);
  if (!lstatSync(file).isFile()) throw new Error("pickup_key_missing");
  return restoreSigningPair(
    JSON.parse(readFileSync(file, "utf8")) as JWK as JsonWebKey,
  );
}

export function removePickupKey(folder: string, recipient: string) {
  rmSync(pickupFile(folder, recipient), { force: true });
}

/**
 * Run a program with the key in its environment only: not in argv, not in this process's
 * environment, not in a file. Resolves to the program's exit code, 128 + n when a signal ended it.
 */
export function runWithSecret(
  program: string[],
  secret: Record<string, string>,
  signal: AbortSignal,
  exitCodeOnAbort: () => number | undefined,
): Promise<number> {
  return new Promise((resolve, reject) => {
    signal.throwIfAborted();
    const child = spawn(program[0], program.slice(1), {
      env: { ...process.env, ...secret },
      stdio: "inherit",
    });
    // Ctrl-C in a terminal already reaches the program, and a second one can force-quit it.
    const stop = () => {
      if (exitCodeOnAbort() !== 130) child.kill("SIGTERM");
      else if (!process.stdin.isTTY) child.kill("SIGINT");
    };
    signal.addEventListener("abort", stop, { once: true });
    child.once("error", (error) => {
      signal.removeEventListener("abort", stop);
      reject(error);
    });
    child.once("close", (code, ended) => {
      signal.removeEventListener("abort", stop);
      resolve(code ?? 128 + (ended ? constants.signals[ended] : 1));
    });
  });
}
