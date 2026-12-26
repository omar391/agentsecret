/**
 * Local secret input and output for configure and release commands.
 *
 * Values never travel through argv, stdout, stderr or logs. Input comes from a piped stdin, an
 * inherited file descriptor (`--value-fd`), or hidden terminal input; an echoing terminal is never
 * read as plain text. A released credential is written only to a new 0600 file created with
 * O_EXCL|O_NOFOLLOW in a parent directory that is not itself a symlink.
 */
import {
  closeSync,
  constants,
  fchmodSync,
  fstatSync,
  fsyncSync,
  lstatSync,
  openSync,
  readSync,
  unlinkSync,
  writeSync,
} from "node:fs";
import { isatty } from "node:tty";
import path from "node:path";

export const MAX_SECRET_BYTES = 8192;

export class SecretInputError extends Error {}

function decodeValue(bytes: Buffer, exact = false): string {
  let text: string;
  try {
    text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: exact }).decode(
      bytes,
    );
  } catch {
    throw new SecretInputError("Secret input is not valid UTF-8.");
  }
  // One trailing newline is how `printf '%s\n'` and most tools end a value.
  if (!exact) text = text.replace(/\r?\n$/, "");
  if (!text) throw new SecretInputError("Secret input is empty.");
  if (Buffer.byteLength(text, "utf8") > MAX_SECRET_BYTES)
    throw new SecretInputError(
      `Secret input exceeds the ${MAX_SECRET_BYTES}-byte limit.`,
    );
  return text;
}

const FD_WAIT = new Int32Array(new SharedArrayBuffer(4));
const FD_WAIT_MS = 10;

/** Read a whole value from an inherited, non-terminal file descriptor. */
export function readSecretFd(fd: number): string {
  if (!Number.isSafeInteger(fd) || fd < 3)
    throw new SecretInputError(
      "--value-fd must name an inherited descriptor numbered 3 or higher.",
    );
  if (isatty(fd))
    throw new SecretInputError(
      "--value-fd is a terminal; terminal input would echo. Pipe the value instead.",
    );
  const chunks: Buffer[] = [];
  const buffer = Buffer.alloc(4096);
  let total = 0;
  for (;;) {
    let read: number;
    try {
      read = readSync(fd, buffer, 0, buffer.length, null);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === "EAGAIN") {
        // A non-blocking descriptor with nothing yet: sleep briefly instead of spinning.
        Atomics.wait(FD_WAIT, 0, 0, FD_WAIT_MS);
        continue;
      }
      throw new SecretInputError("The value descriptor could not be read.");
    }
    if (read === 0) break;
    total += read;
    if (total > MAX_SECRET_BYTES + 2)
      throw new SecretInputError(
        `Secret input exceeds the ${MAX_SECRET_BYTES}-byte limit.`,
      );
    chunks.push(Buffer.from(buffer.subarray(0, read)));
  }
  return decodeValue(Buffer.concat(chunks));
}

/** Read a whole value from a piped (non-terminal) stdin. */
export async function readSecretPipe(
  input: NodeJS.ReadableStream & { isTTY?: boolean },
  { exact = false } = {}, // A replacement must preserve even a BOM or final newline.
): Promise<string> {
  if (input.isTTY)
    throw new SecretInputError(
      "stdin is a terminal; use hidden input or pipe the value.",
    );
  const chunks: Buffer[] = [];
  let total = 0;
  for await (const chunk of input) {
    const bytes = Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk));
    total += bytes.length;
    if (total > MAX_SECRET_BYTES + 2)
      throw new SecretInputError(
        `Secret input exceeds the ${MAX_SECRET_BYTES}-byte limit.`,
      );
    chunks.push(bytes);
  }
  return decodeValue(Buffer.concat(chunks), exact);
}

export class OutFileError extends Error {}

/**
 * Create the credential file before anything is issued, so a path that cannot be used safely is
 * refused before the broker hands out a value. Returns the open descriptor.
 */
export function createCredentialFile(target: string): {
  fd: number;
  path: string;
} {
  if (!target || target.includes("\0"))
    throw new OutFileError("Pass --out-file <path>.");
  const absolute = path.resolve(target);
  const parent = path.dirname(absolute);
  let parentStat;
  try {
    parentStat = lstatSync(parent);
  } catch {
    throw new OutFileError("The --out-file directory does not exist.");
  }
  if (parentStat.isSymbolicLink() || !parentStat.isDirectory())
    throw new OutFileError(
      "The --out-file directory is a symlink or not a directory.",
    );
  let fd: number;
  try {
    fd = openSync(
      absolute,
      constants.O_WRONLY |
        constants.O_CREAT |
        constants.O_EXCL |
        constants.O_NOFOLLOW,
      0o600,
    );
  } catch (error) {
    const code = (error as NodeJS.ErrnoException).code;
    throw new OutFileError(
      code === "EEXIST" || code === "ELOOP"
        ? "The --out-file path already exists (or is a symlink); refusing to overwrite it."
        : "The --out-file path could not be created.",
    );
  }
  try {
    fchmodSync(fd, 0o600);
  } catch {
    closeSync(fd);
    discardCredentialFile({ fd: -1, path: absolute });
    throw new OutFileError("The --out-file mode could not be set.");
  }
  return { fd, path: absolute };
}

export function writeCredentialFile(
  file: { fd: number; path: string },
  value: string,
): void {
  const bytes = Buffer.from(value, "utf8");
  let offset = 0;
  while (offset < bytes.length)
    offset += writeSync(file.fd, bytes, offset, bytes.length - offset);
  fsyncSync(file.fd);
  closeSync(file.fd);
}

/** Remove a credential file this process created, only if it is still the same file. */
export function discardCredentialFile(file: { fd: number; path: string }) {
  try {
    if (file.fd >= 0) {
      const mine = fstatSync(file.fd);
      closeSync(file.fd);
      const current = lstatSync(file.path);
      if (current.ino !== mine.ino || current.dev !== mine.dev) return;
    }
    unlinkSync(file.path);
  } catch {
    /* Nothing was written to it; leaving an empty file is harmless. */
  }
}

/** Broker refusals that mean "this workload has no release configured for that alias". */
const NOT_CONFIGURED = new Set([
  "release_trust_not_configured",
  "release_not_configured",
]);
/**
 * Environment problems, not a missing release: the broker's trust configuration is unreadable,
 * or this job has no CI identity assertion. Retrying (or fixing the job) can succeed.
 */
const UNAVAILABLE = new Set([
  "workload_trust_unconfigured",
  "no_workload_assertion",
]);

/**
 * Deterministic exit code for a failed release step: 3 not configured, 4 refused, 5 unavailable
 * (network, timeout, 429, any 5xx, a broker without readable trust rules, or no CI assertion).
 */
export function releaseExitCode(status?: number, code?: string): 3 | 4 | 5 {
  if (code && NOT_CONFIGURED.has(code)) return 3;
  if (code && UNAVAILABLE.has(code)) return 5;
  if (status === undefined || status >= 500 || status === 429 || status === 408)
    return 5;
  return 4;
}
