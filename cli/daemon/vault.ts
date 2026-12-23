/**
 * Reads single secrets through the official `bws` program.
 *
 * The machine-account token goes to bws in its environment, which only root and this user can see.
 * Whatever bws prints on failure is dropped, because it could repeat the token.
 */
import { execFile } from "node:child_process";
import { readFileSync } from "node:fs";

/** What any grant kind may ask of the vault. */
export interface Vault {
  name(id: string): Promise<string>;
  value(id: string): Promise<string>;
  forget(id?: string): void;
}

const KEEP_MS = 10 * 60_000;

interface Entry {
  name: string;
  value: string;
  readAt: number;
}

export class BwsVault implements Vault {
  #entries = new Map<string, Entry>();
  #reading = new Map<string, Promise<Entry>>();

  constructor(
    private readonly options: {
      bws: string;
      tokenFile: string;
      home: string;
      server?: string;
      now: () => number;
    },
  ) {}

  /** A printable form for the approval text: odd characters show as escapes. */
  async name(id: string): Promise<string> {
    const { name } = await this.#read(id);
    return JSON.stringify(name.slice(0, 80)).replace(
      /[^\x20-\x7e]/g,
      (char) => `\\u${char.charCodeAt(0).toString(16).padStart(4, "0")}`,
    );
  }

  async value(id: string): Promise<string> {
    const entry = this.#entries.get(id);
    if (entry && this.options.now() - entry.readAt < KEEP_MS)
      return entry.value;
    const read = await this.#read(id);
    this.#entries.set(id, read);
    return read.value;
  }

  forget(id?: string): void {
    if (id) this.#entries.delete(id);
    else this.#entries.clear();
  }

  /** Callers that ask at the same time share one bws run. */
  #read(id: string): Promise<Entry> {
    let reading = this.#reading.get(id);
    if (!reading) {
      reading = this.#run(id).finally(() => this.#reading.delete(id));
      this.#reading.set(id, reading);
    }
    return reading;
  }

  async #run(id: string): Promise<Entry> {
    const { bws, tokenFile, home, server, now } = this.options;
    this.#entries.delete(id);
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
