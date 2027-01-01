import { useState } from "react";
import type { AppController } from "../../app/useAppController";
import type { Rule } from "../../app/types";
import { ConfirmDialog } from "../../ui/ConfirmDialog";
import { Modal } from "../../ui/Modal";
import { formatTimestamp } from "../../ui/format";
import { LoginLookup } from "./LoginLookup";
import { StateBadge } from "./KeyList";
import { ciFor, ciLabel, KeyRow, ruleState } from "./model";

type Confirming =
  | { kind: "remove"; rule: Rule }
  | { kind: "resume"; rule: Rule }
  | {
      kind: "reply" | "key";
      rule: Rule;
      fullReply: boolean;
      keyRelease: boolean;
    };

/** One key: where it is stored and everything that may use it. */
export function KeySheet({
  c,
  row,
  onClose,
  onAllow,
  onEdit,
  onTest,
}: {
  c: AppController;
  row: KeyRow;
  onClose: () => void;
  onAllow: () => void;
  onEdit: (rule: Rule) => void;
  onTest: (alias: string) => void;
}) {
  const {
    ciRules,
    dashboardNotice,
    handleAgentAccess,
    handleRemoveRule,
    handleResumeRule,
    vaultConnections,
  } = c;
  const [confirming, setConfirming] = useState<Confirming | null>(null);
  const saved = row.savedAt
    ? `Saved here ${formatTimestamp(row.savedAt * 1000).slice(0, 10)}`
    : "Added in your vault";
  return (
    <>
      <Modal
        title={row.name}
        description={`${row.vault} · ${saved}. The value is never shown.`}
        onClose={onClose}
      >
        <div className="stack">
          {dashboardNotice && (
            <p className="notice notice-info" role="status">
              {dashboardNotice}
            </p>
          )}
          {row.rules.length === 0 && (
            <p>No agent or CI job can use this key yet.</p>
          )}
          {row.rules.map((rule) => {
            const state = ruleState(rule, vaultConnections, true);
            const connected = vaultConnections.some(
              (item) => item.id === rule.connectionId,
            );
            const ci = ciFor(rule, ciRules);
            const fullReply = rule.responseFields === "full_json";
            const keyRelease = rule.agentRelease === true;
            return (
              <section
                key={rule.alias}
                className="card-flat stack-sm"
                aria-label={`Access ${rule.alias}`}
              >
                <div className="row-between">
                  <strong className="mono break">{rule.alias}</strong>
                  <StateBadge state={state} />
                </div>
                {state === "paused" && (
                  <div className="notice notice-warn">
                    <div className="notice-body stack-sm">
                      <span>
                        {connected
                          ? "Paused because this vault's credentials were replaced."
                          : "Paused because its vault was disconnected."}
                      </span>
                      <button
                        type="button"
                        className="btn btn-secondary btn-sm"
                        onClick={() =>
                          connected
                            ? setConfirming({ kind: "resume", rule })
                            : onEdit(rule)
                        }
                      >
                        {connected ? "Turn back on" : "Pick the key again"}
                      </button>
                    </div>
                  </div>
                )}
                <dl className="facts">
                  <dt>Website</dt>
                  <dd>{rule.domains.join(", ")}</dd>
                  <dt>Methods</dt>
                  <dd>{rule.methods.join(", ")}</dd>
                  <dt>Paths</dt>
                  <dd className="mono">
                    {rule.paths.length
                      ? rule.paths.map((path) => <div key={path}>{path}</div>)
                      : "Any path"}
                  </dd>
                  <dt>CI</dt>
                  <dd>
                    {ci.length
                      ? ci.map((item) => (
                          <div key={item.workflow + item.ref}>
                            {ciLabel(item)}
                          </div>
                        ))
                      : "Not allowed. The server admin sets CI access."}
                  </dd>
                  {rule.injectionType && rule.injectionType !== "bearer" && (
                    <>
                      <dt>Key is sent</dt>
                      <dd>{rule.injectionType.replace(/_/g, " ")}</dd>
                    </>
                  )}
                  {rule.desc && (
                    <>
                      <dt>Note</dt>
                      <dd>{rule.desc}</dd>
                    </>
                  )}
                </dl>
                <div className="row">
                  <button
                    type="button"
                    className="btn btn-primary btn-sm"
                    onClick={() => onEdit(rule)}
                  >
                    Edit access
                  </button>
                  <button
                    type="button"
                    className="btn btn-secondary btn-sm"
                    disabled={state !== "on"}
                    onClick={() => onTest(rule.alias)}
                  >
                    Test
                  </button>
                  <button
                    type="button"
                    className="btn btn-danger btn-sm"
                    onClick={() => setConfirming({ kind: "remove", rule })}
                  >
                    Remove access
                  </button>
                </div>
                <div className="row">
                  <button
                    className="btn btn-secondary btn-sm"
                    type="button"
                    aria-pressed={fullReply}
                    onClick={() =>
                      fullReply
                        ? handleAgentAccess(rule.alias, {
                            fullReply: false,
                            keyRelease,
                          })
                        : setConfirming({
                            kind: "reply",
                            rule,
                            fullReply: true,
                            keyRelease,
                          })
                    }
                  >
                    {`Full replies: ${fullReply ? "on" : "off"}`}
                  </button>
                  <button
                    className="btn btn-secondary btn-sm"
                    type="button"
                    aria-pressed={keyRelease}
                    onClick={() =>
                      keyRelease
                        ? handleAgentAccess(rule.alias, {
                            fullReply,
                            keyRelease: false,
                          })
                        : setConfirming({
                            kind: "key",
                            rule,
                            fullReply,
                            keyRelease: true,
                          })
                    }
                  >
                    {`Hand over key: ${keyRelease ? "on" : "off"}`}
                  </button>
                </div>
                <LoginLookup c={c} rule={rule} />
              </section>
            );
          })}
          <button
            type="button"
            className={
              "btn btn-block " +
              (row.rules.length ? "btn-secondary" : "btn-primary")
            }
            onClick={onAllow}
          >
            {row.rules.length ? "Add another access rule" : "Allow access"}
          </button>
        </div>
      </Modal>
      {confirming && (
        <ConfirmDialog
          title={
            confirming.kind === "remove"
              ? `Remove ${confirming.rule.alias}?`
              : confirming.kind === "resume"
                ? `Turn ${confirming.rule.alias} back on?`
                : confirming.kind === "key"
                  ? `Allow handing over the ${confirming.rule.alias} key?`
                  : `Allow full replies for ${confirming.rule.alias}?`
          }
          body={
            confirming.kind === "remove"
              ? "Agents and CI jobs can no longer use the key under this name. The key stays in your vault."
              : confirming.kind === "resume"
                ? "It will use the vault's new credentials, with the same limits as before."
                : confirming.kind === "key"
                  ? "An agent you approve gets the key itself in its own container. It and every program there can then read, copy and send the key anywhere, outside this alias's domain, method and path limits. Removing the agent later does not take the key back: only changing the key at its provider does. You still approve each agent before it gets the key."
                  : "Approved agents see the whole JSON reply from this alias's domains, not only the status or chosen fields. Replies that contain the key are refused, and text that looks like another credential is withheld, but private data in a reply will reach the agent."
          }
          confirmLabel={
            confirming.kind === "remove"
              ? "Remove"
              : confirming.kind === "resume"
                ? "Turn on"
                : "Allow"
          }
          onCancel={() => setConfirming(null)}
          onConfirm={() =>
            confirming.kind === "remove"
              ? handleRemoveRule(confirming.rule.alias)
              : confirming.kind === "resume"
                ? handleResumeRule(confirming.rule)
                : handleAgentAccess(confirming.rule.alias, {
                    fullReply: confirming.fullReply,
                    keyRelease: confirming.keyRelease,
                  })
          }
        />
      )}
    </>
  );
}
