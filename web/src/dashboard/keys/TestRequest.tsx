import { useEffect } from "react";
import type { AppController } from "../../app/useAppController";
import { Modal } from "../../ui/Modal";

/** Send one real request through an alias to check that it works. */
export function TestRequest({
  c,
  alias,
  onClose,
}: {
  c: AppController;
  alias: string;
  onClose: () => void;
}) {
  const {
    policies,
    runSimulation,
    setSimAlias,
    setSimMethod,
    setSimResult,
    setSimUrl,
    simLoading,
    simMethod,
    simResult,
    simUrl,
  } = c;
  const rule = policies.find((policy) => policy.alias === alias);
  useEffect(() => {
    if (!rule) return;
    const host = (rule.domains[0] ?? "").replace(/^\*\./, "");
    const path =
      rule.paths.find((item) => item.startsWith("/") && !item.includes("*")) ??
      "/";
    setSimAlias(alias);
    setSimMethod(rule.methods.includes("GET") ? "GET" : rule.methods[0]);
    setSimUrl(`https://${host}${path}`);
    setSimResult(null);
  }, [alias]);
  const status = simResult?.status;
  const statusClass = !status
    ? "badge badge-danger"
    : status >= 200 && status < 300
      ? "badge badge-success"
      : status >= 400 && status < 500
        ? "badge badge-warn"
        : "badge badge-danger";
  return (
    <Modal
      title={`Test ${alias}`}
      description="Sends one real request. The key is added inside AgentSecret and removed from the reply."
      onClose={onClose}
    >
      <form
        className="stack"
        onSubmit={(event) => {
          event.preventDefault();
          void runSimulation();
        }}
      >
        <label className="field">
          Method
          <select
            className="select"
            aria-label="Test method"
            value={simMethod}
            onChange={(event) => setSimMethod(event.target.value)}
          >
            {(rule?.methods ?? []).map((method) => (
              <option key={method} value={method}>
                {method}
              </option>
            ))}
          </select>
        </label>
        <label className="field">
          Address
          <input
            className="input input-mono"
            aria-label="Test address"
            value={simUrl}
            onChange={(event) => setSimUrl(event.target.value)}
          />
        </label>
        <button
          type="submit"
          className="btn btn-primary btn-block"
          disabled={simLoading || !rule}
        >
          {simLoading ? "Sending…" : "Send request"}
        </button>
        {simResult && (
          <div className="card-flat stack-sm" aria-live="polite">
            <div className="row-between">
              <span className={statusClass}>
                {simResult.status
                  ? `HTTP ${simResult.status}`
                  : "Transport error"}
              </span>
              <span className="subtle">
                {`Redactions: ${simResult.redactionsCount || 0}`}
              </span>
            </div>
            {simResult.error && (
              <p className="notice notice-error" role="alert">
                {simResult.error}
              </p>
            )}
            {simResult.data !== undefined && (
              <pre className="code-block">
                {JSON.stringify(simResult.data, null, 2)}
              </pre>
            )}
          </div>
        )}
      </form>
    </Modal>
  );
}
