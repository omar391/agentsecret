/**
 * Passkey enrolment, split so that no program running as the owner can finish it.
 *
 * - `config/` belongs to root. The daemon reads it and cannot write it.
 * - Root opens a ten-minute window. While it is open, any page can offer a passkey as a candidate.
 * - A candidate has no power. The page shows its check code, the owner types that code into the
 *   admin install, and only then does root store that one passkey.
 *
 * The code is not a secret: reading it from the screen or the terminal gives an attacker nothing.
 */
import { randomBytes } from "node:crypto";
import {
  closeSync,
  constants,
  fstatSync,
  openSync,
  readFileSync,
  renameSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { join } from "node:path";
import { checkCode, type Passkey } from "./passkey";

const WINDOW_MS = 10 * 60_000;
const MAX_CANDIDATES = 20;
const MAX_FILE_BYTES = 256 * 1024;

/** Read a small JSON file without following a link. Missing or damaged files read as null. */
export function readJson(file: string): unknown {
  let fd: number;
  try {
    fd = openSync(file, constants.O_RDONLY | constants.O_NOFOLLOW);
  } catch {
    return null;
  }
  try {
    const info = fstatSync(fd);
    if (!info.isFile() || info.size > MAX_FILE_BYTES) return null;
    return JSON.parse(readFileSync(fd, "utf8"));
  } catch {
    return null;
  } finally {
    closeSync(fd);
  }
}

/** Replace a file in one step, so a reader never sees half of it. */
export function writeJson(file: string, value: unknown, mode = 0o600): void {
  const next = `${file}.${randomBytes(6).toString("hex")}.new`;
  try {
    writeFileSync(next, JSON.stringify(value), { mode, flag: "wx" });
    renameSync(next, file);
  } catch (error) {
    rmSync(next, { force: true });
    throw error;
  }
}

const windowFile = (configDir: string) => join(configDir, "enrolment.json");
const passkeyFile = (configDir: string) => join(configDir, "passkey.json");
const candidateFile = (stateDir: string) => join(stateDir, "candidates.json");

function isPasskey(value: unknown): value is Passkey {
  const passkey = value as Passkey | null;
  return (
    typeof passkey?.credentialId === "string" &&
    typeof passkey.publicKey === "string"
  );
}

/** Root only: let the page collect candidates for ten minutes. */
export function openEnrolment(configDir: string, now = Date.now()): void {
  writeJson(
    windowFile(configDir),
    {
      challenge: randomBytes(32).toString("base64url"),
      expiresAt: now + WINDOW_MS,
    },
    0o640,
  );
}

/** Root only. */
export function closeEnrolment(configDir: string, stateDir: string): void {
  rmSync(windowFile(configDir), { force: true });
  rmSync(candidateFile(stateDir), { force: true });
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

/** The daemon's view: the challenge while root's window is open. */
export function enrolmentChallenge(configDir: string, now: number): string {
  const window = readJson(windowFile(configDir)) as {
    challenge?: unknown;
    expiresAt?: unknown;
  } | null;
  if (
    typeof window?.challenge !== "string" ||
    typeof window.expiresAt !== "number" ||
    now >= window.expiresAt
  )
    throw new Error("enrolment_closed");
  return window.challenge;
}

function readCandidates(stateDir: string): Passkey[] {
  const value = readJson(candidateFile(stateDir));
  return Array.isArray(value) ? value.filter(isPasskey) : [];
}

export function addCandidate(stateDir: string, passkey: Passkey): string {
  const candidates = readCandidates(stateDir);
  if (candidates.length >= MAX_CANDIDATES) throw new Error("enrolment_full");
  writeJson(candidateFile(stateDir), [...candidates, passkey]);
  return checkCode(passkey);
}

/** Root only: find the candidate whose check code the owner typed. */
export function pickCandidate(stateDir: string, typed: string): Passkey {
  const wanted = typed.toUpperCase().replace(/[^A-Z0-9]/g, "");
  const found = readCandidates(stateDir).find(
    (candidate) => checkCode(candidate).replaceAll("-", "") === wanted,
  );
  if (!found) throw new Error("check_code_unknown");
  return found;
}
