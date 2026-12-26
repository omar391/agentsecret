/** Daily counts and the audit log. Neither ever holds a secret or any part of a request. */
import {
  appendFileSync,
  existsSync,
  readFileSync,
  renameSync,
  statSync,
} from "node:fs";
import { readJson, writeJson } from "./enrolment";

export class Usage {
  #day: string;
  #counts: Record<string, number>;

  constructor(
    public file: string,
    private readonly now: () => number,
  ) {
    const stored = readJson(file) as {
      day?: unknown;
      counts?: Record<string, number>;
    } | null;
    if (!stored && existsSync(file)) throw new Error("usage_file_damaged");
    this.#day = typeof stored?.day === "string" ? stored.day : "";
    this.#counts = { ...stored?.counts };
  }

  /**
   * Count one use before it happens. There is no `await` between the check and the count, so
   * parallel calls cannot pass the limit. A use is never given back, even if the call then fails.
   */
  reserve(grantId: string, perDay: number): void {
    const today = new Date(this.now()).toISOString().slice(0, 10);
    // Only move forward: a clock set back must not start a fresh day.
    const fresh = today > this.#day;
    const day = fresh ? today : this.#day;
    const counts = fresh ? {} : this.#counts;
    const used = counts[grantId] ?? 0;
    if (used >= perDay) throw new Error("daily_limit_reached");
    const next = { ...counts, [grantId]: used + 1 };
    try {
      writeJson(this.file, { day, counts: next });
    } catch {
      throw new Error("usage_not_saved");
    }
    this.#day = day;
    this.#counts = next;
  }

  today(grantId: string): number {
    const today = new Date(this.now()).toISOString().slice(0, 10);
    return today > this.#day ? 0 : (this.#counts[grantId] ?? 0);
  }
}

/** The only things an entry may hold. */
export interface AuditEvent {
  event:
    | "worker_deploy"
    | "worker_deposit"
    | "started"
    | "passkey_offered"
    | "grant_requested"
    | "grant_approved"
    | "grant_refused"
    | "grant_revoked"
    | "secret_added"
    | "secret_refused"
    | "ai_call"
    | "ai_refused"
    | "caller_refused";
  request?: string;
  result?: string;
  grant?: string;
  reason?: string;
  status?: number;
  ms?: number;
  /** Refusals left out since the last entry, so a flood cannot push real entries out. */
  dropped?: number;
}

const MAX_LOG_BYTES = 20 * 1024 * 1024;
const REFUSALS_PER_MINUTE = 20;

export class AuditLog {
  #minute = 0;
  #refusals = 0;
  #dropped = 0;

  constructor(
    private readonly file: string,
    private readonly now: () => number,
  ) {}

  write(event: AuditEvent): void {
    const worker =
      event.event === "worker_deposit" || event.event === "worker_deploy";
    if (
      event.event.endsWith("_refused") ||
      (worker &&
        !["stored", "deployed", "write_denied", "outcome_unknown"].includes(
          event.result ?? "",
        ))
    ) {
      const minute = Math.floor(this.now() / 60_000);
      if (minute !== this.#minute) this.#refusals = 0;
      this.#minute = minute;
      if (++this.#refusals > REFUSALS_PER_MINUTE) {
        this.#dropped++;
        return;
      }
    }
    if (this.#dropped && !worker) {
      event = { ...event, dropped: this.#dropped };
      this.#dropped = 0;
    }
    if (existsSync(this.file) && statSync(this.file).size > MAX_LOG_BYTES)
      renameSync(this.file, `${this.file}.1`);
    const at = new Date(this.now()).toISOString();
    appendFileSync(this.file, `${JSON.stringify({ at, ...event })}\n`, {
      mode: 0o600,
    });
  }

  /** Logging must not change the outcome of an operation already decided. */
  tryWrite(event: AuditEvent): void {
    try {
      this.write(event);
    } catch {
      // Preserve the original receipt or error.
    }
  }

  recent(count = 200): unknown[] {
    if (!existsSync(this.file)) return [];
    return readFileSync(this.file, "utf8")
      .trim()
      .split("\n")
      .slice(-count)
      .map((line) => JSON.parse(line) as unknown);
  }
}
