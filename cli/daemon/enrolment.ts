/**
 * Passkey enrolment, split so that no program running as the owner can finish it.
 *
 * - `config/` belongs to root. The daemon reads it and cannot write it.
 * - Root opens a ten-minute window. While it is open, any page can offer a passkey and is told its
 *   check code, but nothing is kept.
 * - The owner types the code from their own page into the admin step. Root passes it to the daemon,
 *   the page offers its passkey again, and only the passkey with that code reaches root, which
 *   checks it once more and stores it. Offering thousands of others does not get in the way.
 *
 * The code is not a secret: reading it from the screen or the terminal gives an attacker nothing.
 */
import { randomBytes } from "node:crypto";
import {
  closeSync,
  constants,
  fstatSync,
  fsyncSync,
  openSync,
  readFileSync,
  renameSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { dirname, join } from "node:path";
import { checkCode, type Passkey } from "./passkey";

const WINDOW_MS = 10 * 60_000;
const MAX_FILE_BYTES = 256 * 1024;

/** Read a small JSON file without following a link. Missing or damaged files read as null. */
export function readJson(file: string, maxBytes = MAX_FILE_BYTES): unknown {
  let fd: number;
  try {
    fd = openSync(file, constants.O_RDONLY | constants.O_NOFOLLOW);
  } catch {
    return null;
  }
  try {
    const info = fstatSync(fd);
    if (!info.isFile() || info.size > maxBytes) return null;
    return JSON.parse(readFileSync(fd, "utf8"));
  } catch {
    return null;
  } finally {
    closeSync(fd);
  }
}

/** Replace a file in one step, so a reader never sees half of it. */
export function writeJson(
  file: string,
  value: unknown,
  mode = 0o600,
  durable = false,
): void {
  const next = `${file}.${randomBytes(6).toString("hex")}.new`;
  try {
    writeFileSync(next, JSON.stringify(value), {
      mode,
      flag: "wx",
      flush: durable,
    });
    renameSync(next, file);
    if (durable) {
      const folder = openSync(dirname(file), constants.O_RDONLY);
      try {
        fsyncSync(folder);
      } finally {
        closeSync(folder);
      }
    }
  } catch (error) {
    rmSync(next, { force: true });
    throw error;
  }
}

const windowFile = (configDir: string) => join(configDir, "enrolment.json");
const passkeyFile = (configDir: string) => join(configDir, "passkey.json");
const offeredFile = (stateDir: string) => join(stateDir, "offered.json");

function isPasskey(value: unknown): value is Passkey {
  const passkey = value as Passkey | null;
  return (
    typeof passkey?.credentialId === "string" &&
    typeof passkey.publicKey === "string"
  );
}

interface Window {
  challenge: string;
  expiresAt: number;
  /** The code the owner typed, once they have. */
  wanted?: string;
}

const plainCode = (typed: string) =>
  typed.toUpperCase().replace(/[^A-Z0-9]/g, "");

/** Root only: let the page offer passkeys for ten minutes. */
export function openEnrolment(configDir: string, now = Date.now()): Window {
  const window: Window = {
    challenge: randomBytes(32).toString("base64url"),
    expiresAt: now + WINDOW_MS,
  };
  writeJson(windowFile(configDir), window, 0o640);
  return window;
}

/** The window root opened, while it lasts. */
export function enrolmentWindow(configDir: string, now: number): Window {
  const window = readJson(windowFile(configDir)) as Partial<Window> | null;
  if (
    typeof window?.challenge !== "string" ||
    typeof window.expiresAt !== "number" ||
    now >= window.expiresAt
  )
    throw new Error("enrolment_closed");
  return window as Window;
}

/** Root only: name the one passkey the daemon may hand over. */
export function expectPasskey(
  configDir: string,
  typed: string,
  now = Date.now(),
): void {
  const wanted = plainCode(typed);
  if (wanted.length !== 12) throw new Error("check_code_invalid");
  const window = enrolmentWindow(configDir, now);
  writeJson(windowFile(configDir), { ...window, wanted }, 0o640);
}

/** Root only. */
export function closeEnrolment(configDir: string, stateDir: string): void {
  rmSync(windowFile(configDir), { force: true });
  rmSync(offeredFile(stateDir), { force: true });
}

/** Root only: this is the single place where a passkey gains power. */
export function savePasskey(configDir: string, passkey: Passkey): void {
  const { credentialId, publicKey } = passkey;
  writeJson(passkeyFile(configDir), { credentialId, publicKey }, 0o640);
}

export function readPasskey(configDir: string): Passkey | null {
  const value = readJson(passkeyFile(configDir));
  return isPasskey(value) ? value : null;
}

/** Hand the passkey to root if it is the expected one; otherwise only name its code. */
export function offerPasskey(
  stateDir: string,
  passkey: Passkey,
  window: Window,
): { checkCode: string; stored: boolean } {
  const code = checkCode(passkey, window.challenge);
  const stored = window.wanted === plainCode(code);
  if (stored) writeJson(offeredFile(stateDir), passkey);
  return { checkCode: code, stored };
}

/** Root only: the offered passkey, if it is the one whose code the owner typed. */
export function takePasskey(
  stateDir: string,
  typed: string,
  window: Window,
): Passkey | null {
  const offered = readJson(offeredFile(stateDir));
  if (!isPasskey(offered)) return null;
  const code = checkCode(offered, window.challenge);
  return plainCode(code) === plainCode(typed) ? offered : null;
}

/** Reads the passkey, and returns the same object until its file changes. */
export function passkeyReader(configDir: string): () => Passkey | null {
  let version = "";
  let passkey: Passkey | null = null;
  return () => {
    const info = statSync(passkeyFile(configDir), {
      bigint: true,
      throwIfNoEntry: false,
    });
    const found = info ? `${info.ino} ${info.ctimeNs} ${info.size}` : "none";
    if (found !== version) {
      passkey = readPasskey(configDir);
      version = found;
    }
    return passkey;
  };
}
