/**
 * Reads single secrets through the official `bws` program.
 *
 * The machine-account token goes to bws in its environment, which only root and this user can see.
 * Whatever bws prints on failure is dropped, because it could repeat the token.
 */
import { execFile } from "node:child_process";
import { readFileSync } from "node:fs";
import { join } from "node:path";

/** What any grant kind may ask of the vault. */
export interface Vault {
  name(id: string): Promise<string>;
  value(id: string): Promise<string>;
  /** The provider refused this key: read it again soon, but keep it until that works. */
  recheck(id: string): void;
  /** Drop every cached key, and any read still running. */
  forget(): void;
}

const KEEP_MS = 10 * 60_000;
const RETRY_MS = 30_000;
const NAMES_PER_MINUTE = 10;

interface Entry {
  name: string;
  value: string;
  readAt: number;
}

export class BwsVault implements Vault {
  #entries = new Map<string, Entry>();
  #reading = new Map<string, Promise<Entry>>();
  #retryAt = new Map<string, number>();
  #round = 0;
  #naming = false;
  #named: number[] = [];

  constructor(
    private readonly options: {
      bws: string;
      tokenFile: string;
      home: string;
      server?: string;
      now: () => number;
    },
  ) {}

  /**
   * A printable form for the approval text: odd characters show as escapes. Any program running as
   * the owner can cause this read without approval, so it runs alone and a few times a minute.
   */
  async name(id: string): Promise<string> {
    const now = this.options.now();
    if (this.#naming) throw new Error("vault_busy");
    this.#named = this.#named.filter((at) => Math.abs(now - at) < 60_000);
    if (this.#named.length >= NAMES_PER_MINUTE)
      throw new Error("too_many_requests");
    this.#named.push(now); // before the read, so failures count too
    this.#naming = true;
    try {
      const { name } = await this.#read(id);
      return JSON.stringify(name.slice(0, 80)).replace(
        /[^\x20-\x7e]/g,
        (char) => `\\u${char.charCodeAt(0).toString(16).padStart(4, "0")}`,
      );
    } finally {
      this.#naming = false;
    }
  }

  async value(id: string): Promise<string> {
    const now = this.options.now();
    const entry = this.#entries.get(id);
    if (entry && now - entry.readAt < KEEP_MS) return entry.value;
    if (now < (this.#retryAt.get(id) ?? 0)) {
      if (entry) return entry.value;
      throw new Error("vault_unavailable");
    }
    const round = this.#round;
    try {
      const read = await this.#read(id);
      if (round === this.#round) this.#entries.set(id, read);
      return read.value;
    } catch (error) {
      if (round === this.#round) this.#retryAt.set(id, now + RETRY_MS);
      const kept = this.#entries.get(id);
      if (kept) return kept.value;
      throw error;
    }
  }

  recheck(id: string): void {
    const entry = this.#entries.get(id);
    if (entry && this.options.now() - entry.readAt > RETRY_MS)
      entry.readAt = -Infinity;
  }

  forget(): void {
    this.#round++;
    this.#entries.clear();
    this.#reading.clear();
    this.#retryAt.clear();
  }

  /** Callers that ask at the same time share one bws run. */
  #read(id: string): Promise<Entry> {
    let reading = this.#reading.get(id);
    if (!reading) {
      const run = this.#run(id).finally(() => {
        if (this.#reading.get(id) === run) this.#reading.delete(id);
      });
      this.#reading.set(id, (reading = run));
    }
    return reading;
  }

  async #run(id: string): Promise<Entry> {
    const { bws, tokenFile, home, server, now } = this.options;
    let output: string;
    try {
      const token = readFileSync(tokenFile, "utf8").trim();
      output = await new Promise<string>((resolve, reject) => {
        execFile(
          bws,
          ["secret", "get", id, "--output", "json", "--color", "no"],
          {
            timeout: 20_000,
            maxBuffer: 256 * 1024,
            env: {
              HOME: home,
              // Without this, programs fall back to a folder that outlives an uninstall.
              TMPDIR: join(home, "tmp"),
              PATH: "/usr/bin:/bin",
              BWS_ACCESS_TOKEN: token,
              ...(server ? { BWS_SERVER_URL: server } : {}),
            },
          },
          (error, stdout) =>
            error ? reject(new Error("bws_failed")) : resolve(stdout),
        );
      });
    } catch {
      throw new Error("vault_unavailable");
    }
    let secret: { id?: unknown; key?: unknown; value?: unknown };
    try {
      secret = JSON.parse(output);
    } catch {
      throw new Error("vault_reply_invalid");
    }
    if (
      secret?.id !== id ||
      typeof secret.key !== "string" ||
      typeof secret.value !== "string"
    )
      throw new Error("vault_reply_invalid");
    const value = secret.value.trim();
    // It becomes an HTTP header, so allow visible characters only.
    if (!/^[\x21-\x7e]{8,8192}$/.test(value))
      throw new Error("secret_value_unusable");
    return { name: secret.key, value, readAt: now() };
  }
}
