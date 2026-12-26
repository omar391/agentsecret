/** A secret's first approved use fixes its class, even after the grant is gone. */
import { lstatSync } from "node:fs";
import { join } from "node:path";
import { readJson, writeJson } from "./enrolment";

const SECRET_ID = /^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/;
type Class = "proxy" | "open" | "deposit" | "cloudflare";
export const proxied = (kind: string) => kind === "ai-key";

export class SecretClasses {
  readonly #file: string;
  #claims: Record<string, Class> = {};

  constructor(stateDir: string) {
    this.#file = join(stateDir, "secret-classes.json");
    const missing = !lstatSync(this.#file, { throwIfNoEntry: false });
    let changed = missing;
    if (!missing) {
      const saved = readJson(this.#file, 16 * 1024 * 1024);
      if (
        !saved ||
        typeof saved !== "object" ||
        Array.isArray(saved) ||
        Object.entries(saved).some(
          ([id, value]) =>
            !SECRET_ID.test(id) ||
            (value !== "proxy" &&
              value !== "open" &&
              value !== "deposit" &&
              value !== "cloudflare"),
        )
      )
        throw new Error("classes_file_damaged");
      this.#claims = saved as Record<string, Class>;
    }
    // 3.2.0 ignores classes and can approve AI keys during a downgrade.
    // Reconcile before GrantBook discards unverifiable records. A missing
    // class file always puts every previously granted ID on the safer side.
    const file = join(stateDir, "grants.json");
    if (lstatSync(file, { throwIfNoEntry: false })) {
      const stored = readJson(file);
      if (!Array.isArray(stored)) throw new Error("grants_file_damaged");
      for (const grant of stored) {
        const id = grant?.fields?.secretId;
        if (!missing && grant?.kind !== "ai-key") continue;
        if (
          typeof id === "string" &&
          SECRET_ID.test(id) &&
          this.#claims[id] !== "proxy"
        ) {
          if (
            this.#claims[id] === "cloudflare" ||
            this.#claims[id] === "deposit"
          )
            throw new Error("secret_class_conflict");
          this.#claims[id] = "proxy";
          changed = true;
        }
      }
    }
    if (changed) writeJson(this.#file, this.#claims, 0o600, true);
  }

  check(id: unknown, wanted: Class): string {
    if (typeof id !== "string" || !SECRET_ID.test(id))
      throw new Error("secret_id_invalid");
    if (this.#claims[id] && this.#claims[id] !== wanted)
      throw new Error("secret_class_conflict");
    return id;
  }

  claim(id: string, wanted: Class): void {
    this.check(id, wanted);
    if (this.#claims[id]) return;
    const next = { ...this.#claims, [id]: wanted };
    writeJson(this.#file, next, 0o600, true);
    this.#claims = next;
  }

  require(id: string, wanted: Class): void {
    if (this.#claims[id] !== wanted) throw new Error("secret_class_conflict");
  }
}
