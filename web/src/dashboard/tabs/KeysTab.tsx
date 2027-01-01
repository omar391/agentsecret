import { useState } from "react";
import type { AppController } from "../../app/useAppController";
import { buildKeyRows, keyId } from "../keys/model";
import { AddKey } from "../keys/AddKey";
import { KeyList } from "../keys/KeyList";
import { KeySheet } from "../keys/KeySheet";
import { RuleForm } from "../keys/RuleForm";
import { TestRequest } from "../keys/TestRequest";
import { PrivateInputRequests } from "../secrets/PrivateInputRequests";
import { Modal } from "../../ui/Modal";
import { PageHeader } from "../PageHeader";

type Sheet =
  | { type: "key"; id: string }
  | { type: "rule"; pickKey: boolean }
  | { type: "add" }
  | { type: "test"; alias: string }
  | null;

const wide = () =>
  typeof window !== "undefined" &&
  typeof window.matchMedia === "function" &&
  window.matchMedia("(min-width: 900px)").matches;

export function KeysTab({ c }: { c: AppController }) {
  const {
    ciRules,
    editingRule,
    policies,
    policiesLoaded,
    privateInputNextCursor,
    privateInputRequests,
    savedKeys,
    savedKeysLoaded,
    setDashboardNotice,
    setActiveTab,
    startRule,
    user,
    vaultConnections,
    vaultConnectionsLoaded,
  } = c;
  const [sheet, setSheet] = useState<Sheet>(null);
  const [view, setView] = useState<"list" | "table">(() =>
    wide() ? "table" : "list",
  );
  const [query, setQuery] = useState("");

  const rows = buildKeyRows(savedKeys, policies, vaultConnections);
  const needle = query.trim().toLowerCase();
  const visible = needle
    ? rows.filter((row) =>
        [
          row.name,
          row.vault,
          ...row.rules.flatMap((rule) => [rule.alias, ...rule.domains]),
        ]
          .join(" ")
          .toLowerCase()
          .includes(needle),
      )
    : rows;
  const loaded = policiesLoaded && vaultConnectionsLoaded && savedKeysLoaded;
  const steps: [string, boolean][] = [
    ["Connect a vault", vaultConnections.length > 0],
    ["Add a key", rows.length > 0],
    ["Allow access", policies.length > 0],
  ];
  const used = user?.quotaUsed ?? 0;
  const limit = user?.quotaLimit ?? 0;
  const selected =
    sheet?.type === "key" ? rows.find((row) => row.id === sheet.id) : undefined;
  const waiting =
    privateInputRequests.length > 0 || Boolean(privateInputNextCursor);

  return (
    <>
      <PageHeader
        title="Keys"
        description="Your stored keys and what may use each one. Values are never shown."
        actions={
          <button
            type="button"
            className="btn btn-primary"
            onClick={() => setSheet({ type: "add" })}
          >
            Add key
          </button>
        }
      />
      {limit > 0 && used >= limit * 0.9 && (
        <p className="notice notice-warn" role="status">
          {`${used.toLocaleString()} of ${limit.toLocaleString()} requests used this month.`}
        </p>
      )}
      {waiting && <PrivateInputRequests c={c} />}
      {loaded && steps.some(([, done]) => !done) && (
        <ol className="setup-steps" aria-label="Setup">
          {steps.map(([label, done]) => (
            <li key={label} data-done={done}>
              {label}
            </li>
          ))}
          <li data-done={false}>
            <button
              type="button"
              className="link-btn"
              onClick={() => setActiveTab("connect")}
            >
              Connect an agent
            </button>
          </li>
        </ol>
      )}
      {loaded && vaultConnections.length === 0 && rows.length === 0 ? (
        <section className="card">
          <p className="empty-state">
            <strong>Start by connecting a vault.</strong>
            Your keys are stored there.
          </p>
          <button
            type="button"
            className="btn btn-primary"
            onClick={() => setActiveTab("vaults")}
          >
            Connect a vault
          </button>
        </section>
      ) : (
        <>
          <div className="key-toolbar">
            <input
              className="input"
              type="search"
              aria-label="Search keys"
              placeholder="Search keys"
              value={query}
              onChange={(event) => setQuery(event.target.value)}
            />
            <div className="segmented" role="group" aria-label="Layout">
              {(["list", "table"] as const).map((option) => (
                <button
                  key={option}
                  type="button"
                  aria-pressed={view === option}
                  onClick={() => setView(option)}
                >
                  {option === "list" ? "List" : "Table"}
                </button>
              ))}
            </div>
          </div>
          {!loaded ? (
            <div className="stack-sm" aria-busy="true">
              <span className="sr-only">Loading keys…</span>
              <div className="skeleton" style={{ width: "80%" }} />
              <div className="skeleton" style={{ width: "60%" }} />
            </div>
          ) : visible.length === 0 ? (
            <p className="empty-state">
              <strong>
                {rows.length ? "No key matches." : "No keys yet."}
              </strong>
              {rows.length ? "Try another search." : "Add your first key."}
            </p>
          ) : (
            <KeyList
              rows={visible}
              view={view}
              ci={ciRules}
              connections={vaultConnections}
              onOpen={(id) => {
                setDashboardNotice(null);
                setSheet({ type: "key", id });
              }}
            />
          )}
        </>
      )}
      {selected && (
        <KeySheet
          c={c}
          row={selected}
          onClose={() => setSheet(null)}
          onAllow={() => {
            startRule({
              connectionId: selected.connectionId,
              secretId: selected.reference,
              keyName: selected.savedAt ? selected.name : undefined,
            });
            setSheet({
              type: "rule",
              pickKey: !selected.connectionId || !selected.reference,
            });
          }}
          onEdit={(rule) => {
            startRule({ rule });
            setSheet({ type: "rule", pickKey: true });
          }}
          onTest={(alias) => setSheet({ type: "test", alias })}
        />
      )}
      {sheet?.type === "rule" && (
        <Modal
          title={editingRule ? `Edit ${editingRule}` : "Allow access"}
          description="Agents and CI jobs get to use the key, not to read it."
          onClose={() => setSheet(null)}
        >
          <RuleForm
            c={c}
            pickKey={sheet.pickKey}
            onSaved={(connectionId, secretId) =>
              setSheet({ type: "key", id: keyId(connectionId, secretId) })
            }
          />
        </Modal>
      )}
      {sheet?.type === "add" && (
        <AddKey
          c={c}
          onClose={() => setSheet(null)}
          onAllow={(connectionId, secretId, keyName) => {
            startRule({ connectionId, secretId, keyName });
            setSheet({ type: "rule", pickKey: false });
          }}
          onExisting={() => {
            startRule({});
            setSheet({ type: "rule", pickKey: true });
          }}
        />
      )}
      {sheet?.type === "test" && (
        <TestRequest c={c} alias={sheet.alias} onClose={() => setSheet(null)} />
      )}
    </>
  );
}
