/**
 * Grants: what the owner approved with Touch ID, and nothing else.
 *
 * This is the interface for later steps. A new ability is a `GrantKind`: it checks its own request
 * and lists, in plain lines, everything it would allow. The book adds the name, daily limit and end
 * date, has the owner sign the exact text, and hands back the fields only while the grant is live.
 *
 * A stored grant keeps its signature. On load its text is rebuilt from its fields and the signature
 * is checked again, so an edited file cannot widen it and a replaced passkey ends it.
 */
import { randomBytes } from "node:crypto";
import { readJson, writeJson } from "./enrolment";
import {
  challengeFor,
  verifyAssertion,
  type AssertionInput,
  type Passkey,
} from "./passkey";

export interface GrantKind<Fields = Record<string, unknown>> {
  most?: { perDay: number; days: number };
  approving?(fields: Fields): void;
  /** Validate a caller's request. Only returned fields are kept. */
  prepare(input: Record<string, unknown>): Promise<Fields>;
  /** Every permission in these fields, one line each. Must depend on nothing else. */
  lines(fields: Fields): string[];
}

export interface Grant {
  id: string;
  name: string;
  kind: string;
  fields: Record<string, unknown>;
  perDay: number;
  expiresAt: string;
  text: string;
  approval: AssertionInput;
  revoked?: boolean;
}

type Proposal = Omit<Grant, "approval" | "revoked"> & { askedAt: number };

/** Bind the unseen revision as well as the exact displayed text. Keep old challenges unchanged. */
export function grantChallenge(
  grant: Pick<Grant, "id" | "kind" | "fields" | "text">,
  text = grant.text,
): string {
  if (grant.kind === "update") {
    if (typeof grant.fields.revision !== "string")
      throw new Error("fields_invalid");
    return challengeFor(grant.id, text + "\0" + grant.fields.revision);
  }
  return challengeFor(grant.id, text);
}

const REQUEST_LIFETIME_MS = 5 * 60_000;
const MAX_PROPOSALS = 8;
const DAY_MS = 86_400_000;
const NAME = /^[a-z0-9][a-z0-9-]{0,39}$/;

function wholeNumber(value: unknown, most: number, code: string): number {
  if (
    !Number.isInteger(value) ||
    (value as number) < 1 ||
    (value as number) > most
  )
    throw new Error(code);
  return value as number;
}

export class GrantBook {
  #grants: Grant[] = [];
  #proposals = new Map<string, Proposal>();
  /** Grants already checked, and against which passkey. The passkey object changes with its file. */
  #checked = new WeakMap<Grant, Passkey>();

  constructor(
    private readonly options: {
      file: string;
      origin: string;
      kinds: Record<string, GrantKind<any>>;
      passkey: () => Passkey | null;
      now: () => number;
      changed?: () => void;
    },
  ) {
    const stored = readJson(options.file);
    if (Array.isArray(stored))
      this.#grants = stored.filter((grant) => this.#genuine(grant));
  }

  #kind(name: unknown): GrantKind {
    if (typeof name !== "string" || !Object.hasOwn(this.options.kinds, name))
      throw new Error("kind_unknown");
    return this.options.kinds[name]!;
  }

  #text(grant: Omit<Grant, "text" | "approval" | "revoked">): string {
    const lines = [
      "AgentSecret grant",
      `Name: ${grant.name}`,
      ...this.#kind(grant.kind).lines(grant.fields),
      `Daily limit: ${grant.perDay} calls`,
      `Expires: ${grant.expiresAt}`,
      `Request: ${grant.id}`,
    ];
    // One line per entry, plain characters only: a name cannot add, hide or reorder lines.
    if (lines.some((line) => !/^[\x20-\x7e]{1,500}$/.test(line)))
      throw new Error("text_invalid");
    return lines.join("\n");
  }

  #genuine(grant: Grant): boolean {
    const passkey = this.options.passkey();
    if (!passkey) return false;
    if (this.#checked.get(grant) === passkey) return true;
    try {
      if (grant.text !== this.#text(grant)) return false;
      verifyAssertion(grant.approval, {
        origin: this.options.origin,
        challenge: grantChallenge(grant),
        passkey,
      });
      this.#checked.set(grant, passkey);
      return true;
    } catch {
      return false;
    }
  }

  #live(grant: Grant): boolean {
    return !grant.revoked && this.options.now() < Date.parse(grant.expiresAt);
  }

  /** Refuse a request that could not be proposed, before anything is done for it. */
  check({ name, perDay, days }: Record<string, unknown>): string {
    if (!this.options.passkey()) throw new Error("no_passkey");
    if (typeof name !== "string" || !NAME.test(name))
      throw new Error("name_invalid");
    wholeNumber(perDay, 100_000, "daily_limit_invalid");
    wholeNumber(days, 365, "days_invalid");
    this.#prune();
    this.#checkRoom(name);
    return name;
  }

  async propose(input: Record<string, unknown>): Promise<Proposal> {
    const { kind, fields, perDay, days } = input;
    const name = this.check(input);
    if (!fields || typeof fields !== "object" || Array.isArray(fields))
      throw new Error("fields_invalid");
    const ability = this.#kind(kind);
    if (ability.most) {
      wholeNumber(perDay, ability.most.perDay, "daily_limit_invalid");
      wholeNumber(days, ability.most.days, "days_invalid");
    }
    const prepared = await ability.prepare(fields as Record<string, unknown>);
    this.#checkRoom(name);
    const draft = {
      id: randomBytes(16).toString("hex"),
      name,
      kind: kind as string,
      fields: prepared,
      perDay: perDay as number,
      expiresAt: new Date(
        this.options.now() + (days as number) * DAY_MS,
      ).toISOString(),
    };
    const proposal = {
      ...draft,
      text: this.#text(draft),
      askedAt: this.options.now(),
    };
    this.#proposals.set(proposal.id, proposal);
    return proposal;
  }

  #checkRoom(name: string): void {
    if (this.#grants.some((grant) => grant.name === name && this.#live(grant)))
      throw new Error("name_in_use");
    if (this.#proposals.size >= MAX_PROPOSALS)
      throw new Error("too_many_requests_waiting");
  }

  #prune(): void {
    for (const [id, proposal] of this.#proposals)
      if (this.options.now() - proposal.askedAt > REQUEST_LIFETIME_MS)
        this.#proposals.delete(id);
  }

  /** The waiting request, exactly as the owner must see it. */
  proposal(id: string): Proposal {
    const proposal = this.#proposals.get(id);
    if (!proposal) throw new Error("request_unknown");
    if (this.options.now() - proposal.askedAt > REQUEST_LIFETIME_MS) {
      this.#proposals.delete(id);
      throw new Error("request_expired");
    }
    return proposal;
  }

  discard(id: string): void {
    this.#proposals.delete(id);
  }

  approve(id: string, input: Partial<AssertionInput> & { text?: unknown }) {
    const { askedAt: _, ...proposal } = this.proposal(id);
    const passkey = this.options.passkey();
    if (!passkey) throw new Error("no_passkey");
    verifyAssertion(input, {
      origin: this.options.origin,
      challenge: grantChallenge(proposal, String(input.text)),
      passkey,
    });
    if (input.text !== proposal.text)
      throw new Error("text_differs_from_request");
    if (this.#grants.some((g) => g.name === proposal.name && this.#live(g)))
      throw new Error("name_in_use");
    this.#kind(proposal.kind).approving?.(proposal.fields);
    this.#proposals.delete(id); // single use
    const { credentialId, authenticatorData, clientDataJSON, signature } =
      input as AssertionInput;
    const grant: Grant = {
      ...proposal,
      approval: { credentialId, authenticatorData, clientDataJSON, signature },
    };
    const next = [...this.#grants.filter((other) => this.#live(other)), grant];
    // A failed save leaves the class claimed but gives no power.
    this.#save(next);
    return grant;
  }

  #save(next: Grant[]): void {
    writeJson(this.options.file, next);
    this.#grants = next;
    this.options.changed?.();
  }

  /** Taking power away needs no Touch ID. */
  revoke(name: unknown): string {
    const grant = this.#grants.find((g) => g.name === name && this.#live(g));
    if (!grant) throw new Error("grant_unknown");
    grant.revoked = true;
    this.#save(this.#grants);
    return grant.id;
  }

  /** The live grant of this name, checked against the passkey now in force. */
  active(name: string): Grant {
    const grant = this.#grants.find((g) => g.name === name && this.#live(g));
    if (!grant || !this.#genuine(grant)) throw new Error("grant_unknown");
    return grant;
  }

  /** The live grant that passes `test`. The signature is checked last, on that one only. */
  find(test: (grant: Grant) => boolean): Grant | undefined {
    const grant = this.#grants.find((g) => this.#live(g) && test(g));
    return grant && this.#genuine(grant) ? grant : undefined;
  }

  list(): Grant[] {
    return this.#grants.filter(
      (grant) => this.#live(grant) && this.#genuine(grant),
    );
  }
}
