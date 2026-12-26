/** One pending page across adds and Worker actions. Only the page supplies an entry. */
import { createHash, randomBytes } from "node:crypto";
import { verifyAssertion, type Passkey } from "./passkey";

const lifetime = 5 * 60_000;
type Route = "add" | "deposit" | "deploy";
type View = { text: string; challenge: string; enter: boolean };
type Receipt = { result: string; grantId?: string; versionId?: string };
type Pending = {
  route: Route;
  ticket: string;
  view: () => Promise<View & { credentialId: string; expires: number }>;
  approve: (input: Record<string, string>) => Promise<Receipt>;
  cancel: () => string;
};

export function pendingEntries(options: {
  origin: string;
  now: () => number;
  tick: () => number;
  passkey: () => Passkey | null;
}) {
  const { now, tick, passkey, origin } = options;
  let pending: Pending | undefined;

  function request(action: {
    route: Route;
    ticket: string;
    signal?: AbortSignal;
    report: (code: string, id: string) => void;
    validate: (value: unknown) => string;
    prepare: (context: {
      id: string;
      expires: number;
      check: () => void;
    }) => Promise<
      View & {
        store: (entry: string, consume: () => void) => Promise<Receipt>;
      }
    >;
  }) {
    const { route, ticket, signal } = action;
    // Tickets route the browser. A fresh daemon ID binds each attempt.
    const id = randomBytes(16).toString("hex");
    const unknown =
      route === "add" ? "save_outcome_unknown" : "outcome_unknown";
    const refused = route + "_refused";
    const invalid = route + "_invalid";
    const report = (code: string) => {
      action.report(code, id);
      return code;
    };
    if (pending) return report(route === "add" ? "vault_busy" : "worker_busy");
    const key = passkey();
    if (!key) return report("no_passkey");
    const expires = now() + lifetime;
    const deadline = tick() + lifetime;
    let resolve!: (result: string | Receipt) => void;
    const receipt = new Promise<string | Receipt>((done) => {
      resolve = done;
    });
    let checking = false;
    let consumed = false;
    let stopped = false;
    let result: string | undefined;
    const timer = setTimeout(() => cancel("request_expired"), lifetime).unref();
    const abort = () => cancel("cancelled");
    function finish(code: string, versionId?: string) {
      if (result) return result;
      clearTimeout(timer);
      signal?.removeEventListener("abort", abort);
      pending = undefined;
      result = report(code);
      resolve(versionId ? { result, versionId } : result);
      return result;
    }
    function cancel(code: string) {
      stopped = true;
      return consumed ? unknown : finish(code);
    }
    function check() {
      if (result || stopped) throw new Error("request_unknown");
      if (now() >= expires || tick() >= deadline)
        throw new Error(cancel("request_expired"));
      if (key !== passkey()) throw new Error(cancel("passkey_changed"));
    }
    function consume() {
      if (consumed) throw new Error("request_unknown");
      check();
      consumed = true; // Hold the slot until the write settles, even on disconnect.
    }

    const ready = Promise.resolve()
      .then(() => {
        check();
        return action.prepare({ id, expires, check });
      })
      .catch((error) => {
        finish(error instanceof EntryError ? error.message : refused);
        return undefined;
      });

    const approve = async (input: Record<string, string>): Promise<Receipt> => {
      if (checking || result) return { result: "request_unknown" };
      checking = true;
      try {
        const view = await ready;
        check();
        const {
          value,
          text,
          credentialId,
          clientDataJSON,
          authenticatorData,
          signature,
          ...other
        } = input;
        if (
          !view ||
          text !== view.text ||
          Object.keys(other).length ||
          view.enter !== Object.hasOwn(input, "value")
        )
          return { result: finish(invalid) };
        // Bind approval to the exact submission and count padding toward the limit.
        const raw = view.enter ? value : "";
        if (typeof raw !== "string" || Buffer.byteLength(raw) > 8192)
          return {
            result: finish(route === "add" ? "secret_value_unusable" : refused),
          };
        const entry = view.enter ? action.validate(raw.trim()) : "";
        const challenge = createHash("sha256")
          .update(view.challenge + "\0" + raw)
          .digest("base64url");
        verifyAssertion(
          { credentialId, clientDataJSON, authenticatorData, signature },
          { origin, challenge, passkey: key },
        );
        const saved = await view.store(entry, consume);
        return { ...saved, result: finish(saved.result, saved.versionId) };
      } catch (error) {
        const code = error instanceof EntryError ? error.message : refused;
        return { result: finish(consumed ? unknown : code) };
      }
    };
    pending = {
      route,
      ticket,
      approve,
      cancel: abort,
      async view() {
        const view = await ready;
        check();
        if (!view || checking) throw new Error("request_unknown");
        const { text, challenge, enter } = view;
        return {
          text,
          challenge,
          enter,
          expires,
          credentialId: key.credentialId,
        };
      },
    };
    if (signal?.aborted) abort();
    else signal?.addEventListener("abort", abort, { once: true });
    return receipt;
  }

  function once(route: string, ticket: string) {
    if (!pending || pending.route !== route || pending.ticket !== ticket)
      throw new Error("request_unknown");
    return pending;
  }
  return { request, once };
}

/** Only fixed, locally chosen codes may cross the approval boundary. */
export class EntryError extends Error {}
export type PendingEntries = ReturnType<typeof pendingEntries>;
