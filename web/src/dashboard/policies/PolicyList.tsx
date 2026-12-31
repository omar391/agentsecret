import React, { useState } from "react";
import { ConfirmDialog } from "../../ui/ConfirmDialog";
import type { AppController } from "../../app/useAppController";

export function PolicyList({ c }: { c: AppController }) {
  const {
    editLoginEnabled,
    editLoginFieldPath,
    editLoginTitle,
    editLoginUris,
    editLoginUsername,
    editingLoginAlias,
    handleAgentAccess,
    handleUpdateLoginLocator,
    policies,
    policiesLoaded,
    setEditLoginEnabled,
    setEditLoginFieldPath,
    setEditLoginTitle,
    setEditLoginUris,
    setEditLoginUsername,
    setEditingLoginAlias,
    vaultConnections,
  } = c;
  const [confirming, setConfirming] = useState<{
    alias: string;
    turnOn: "reply" | "key";
    fullReply: boolean;
    keyRelease: boolean;
  } | null>(null);
  return (
    <div className="card">
      <div className="card-header">
        <div>
          <h2 className="card-title">Active Whitelisted Policies</h2>
          <p className="card-desc">
            Each alias may reach only its listed domains with its listed
            methods.
          </p>
        </div>
        <span className="badge">{policies.length} total</span>
      </div>
      {!policiesLoaded ? (
        <div className="stack-sm" aria-busy="true">
          <span className="sr-only">Loading policies…</span>
          <div className="skeleton" style={{ width: "80%" }} />
          <div className="skeleton" style={{ width: "60%" }} />
        </div>
      ) : policies.length === 0 ? (
        <p className="empty-state">
          <strong>No policies yet.</strong>
          Register an alias above to let an agent reach one approved API.
        </p>
      ) : (
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr style={{ textAlign: "left" }}>
                <th>Alias</th>
                <th>Target Domains</th>
                <th>Methods</th>
                <th>Credential placement</th>
                <th>Description</th>
                <th>Firewall</th>
                <th>Locator</th>
                <th>Agent access</th>
              </tr>
            </thead>
            <tbody>
              {policies.map((p) => (
                <React.Fragment key={p.alias}>
                  <tr>
                    <td>{p.alias}</td>
                    <td>
                      <code>{p.domains}</code>
                    </td>
                    <td>{p.methods}</td>
                    <td>
                      {p.injectionType === "body_placeholder" ? (
                        <>
                          Request body: one{" "}
                          <code>{"{{AGENTSECRET_SECRET}}"}</code>
                        </>
                      ) : (
                        p.injectionType || "bearer"
                      )}
                    </td>
                    <td>{p.desc}</td>
                    <td>✓ Whitelisted</td>
                    <td>
                      {vaultConnections.some(
                        (connection) =>
                          connection.id === p.connectionId &&
                          connection.provider === "onepassword-connect",
                      ) && p.secretId ? (
                        <button
                          className="btn btn-secondary btn-sm"
                          type="button"
                          onClick={() => {
                            setEditingLoginAlias(p.alias);
                            const selector = p.findSelector;
                            const enabled = selector?.kind === "login_lookup";
                            setEditLoginEnabled(enabled);
                            setEditLoginTitle(enabled ? selector.title : "");
                            setEditLoginUsername(
                              enabled ? selector.username || "" : "",
                            );
                            setEditLoginUris(
                              enabled ? (selector.uris || []).join("\n") : "",
                            );
                            setEditLoginFieldPath(
                              enabled ? selector.fieldPath || "" : "",
                            );
                          }}
                        >
                          {p.findSelector?.kind === "login_lookup"
                            ? "Edit login lookup"
                            : "Configure login lookup"}
                        </button>
                      ) : (
                        "—"
                      )}
                    </td>
                    <td>
                      <AgentAccessButtons
                        policy={p}
                        onChange={(turnOn, next) =>
                          turnOn
                            ? setConfirming({ alias: p.alias, turnOn, ...next })
                            : handleAgentAccess(p.alias, next)
                        }
                      />
                    </td>
                  </tr>
                  {editingLoginAlias === p.alias && (
                    <tr>
                      <td colSpan={8}>
                        <form
                          aria-label={`Edit login lookup ${p.alias}`}
                          onSubmit={handleUpdateLoginLocator}
                          style={{ display: "grid", gap: "8px" }}
                        >
                          <label className="check">
                            <input
                              type="checkbox"
                              checked={editLoginEnabled}
                              onChange={(event) =>
                                setEditLoginEnabled(event.target.checked)
                              }
                            />{" "}
                            Enable this exact login lookup
                          </label>
                          {editLoginEnabled && (
                            <>
                              <label className="field">
                                Exact Connect item title
                                <input
                                  className="input"
                                  value={editLoginTitle}
                                  onChange={(event) =>
                                    setEditLoginTitle(event.target.value)
                                  }
                                  maxLength={128}
                                  required
                                />
                              </label>
                              <label className="field">
                                Exact username
                                <input
                                  className="input"
                                  value={editLoginUsername}
                                  onChange={(event) =>
                                    setEditLoginUsername(event.target.value)
                                  }
                                  maxLength={512}
                                  required
                                />
                              </label>
                              <label className="field">
                                Exact item URLs (one per line)
                                <textarea
                                  className="textarea"
                                  value={editLoginUris}
                                  onChange={(event) =>
                                    setEditLoginUris(event.target.value)
                                  }
                                  rows={3}
                                  required
                                />
                              </label>
                              <label className="field">
                                Exact password field label (optional)
                                <input
                                  className="input"
                                  value={editLoginFieldPath}
                                  onChange={(event) =>
                                    setEditLoginFieldPath(event.target.value)
                                  }
                                  maxLength={256}
                                />
                              </label>
                            </>
                          )}
                          <p>
                            Updating this policy invalidates existing agent
                            grants. Those agents must consent again.
                          </p>
                          <div>
                            <button
                              className="btn btn-secondary btn-sm"
                              type="submit"
                            >
                              Save locator
                            </button>{" "}
                            <button
                              className="btn btn-secondary btn-sm"
                              type="button"
                              onClick={() => setEditingLoginAlias(null)}
                            >
                              Cancel
                            </button>
                          </div>
                        </form>
                      </td>
                    </tr>
                  )}
                </React.Fragment>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {confirming && (
        <ConfirmDialog
          title={
            confirming.turnOn === "key"
              ? `Allow handing over the ${confirming.alias} key?`
              : `Allow full replies for ${confirming.alias}?`
          }
          body={
            confirming.turnOn === "key"
              ? "An agent you approve gets the key itself in its own container. It and every program there can then read, copy and send the key anywhere, outside this alias's domain, method and path limits. Removing the agent later does not take the key back: only changing the key at its provider does. You still approve each agent before it gets the key."
              : "Approved agents see the whole JSON reply from this alias's domains, not only the status or chosen fields. Replies that contain the key are refused, and text that looks like another credential is withheld, but private data in a reply will reach the agent."
          }
          confirmLabel="Allow"
          onCancel={() => setConfirming(null)}
          onConfirm={() =>
            handleAgentAccess(confirming.alias, {
              fullReply: confirming.fullReply,
              keyRelease: confirming.keyRelease,
            })
          }
        />
      )}
    </div>
  );
}

/** Two switches per alias, both off by default. Turning one on asks first; turning it off does not. */
function AgentAccessButtons({
  policy,
  onChange,
}: {
  policy: AppController["policies"][number];
  onChange: (
    turnOn: "reply" | "key" | null,
    next: { fullReply: boolean; keyRelease: boolean },
  ) => void;
}) {
  const fullReply = policy.responseFields === "full_json";
  const keyRelease = policy.agentRelease === true;
  return (
    <div className="stack-sm">
      <button
        className="btn btn-secondary btn-sm"
        type="button"
        aria-pressed={fullReply}
        onClick={() =>
          onChange(fullReply ? null : "reply", {
            fullReply: !fullReply,
            keyRelease,
          })
        }
      >
        Full replies: {fullReply ? "on" : "off"}
      </button>
      <button
        className="btn btn-secondary btn-sm"
        type="button"
        aria-pressed={keyRelease}
        onClick={() =>
          onChange(keyRelease ? null : "key", {
            fullReply,
            keyRelease: !keyRelease,
          })
        }
      >
        Hand over key: {keyRelease ? "on" : "off"}
      </button>
    </div>
  );
}
