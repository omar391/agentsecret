import type { CiRule, VaultConnection } from "../../app/types";
import { ciFor, keyState, KeyRow, KeyState, ruleState } from "./model";

const STATE: Record<KeyState, [string, string]> = {
  on: ["badge badge-success", "In use"],
  paused: ["badge badge-warn", "Paused"],
  none: ["badge", "No access"],
};

export function StateBadge({ state }: { state: KeyState }) {
  const [className, label] = STATE[state];
  return <span className={className}>{label}</span>;
}

export function KeyList({
  rows,
  view,
  ci,
  connections,
  onOpen,
}: {
  rows: KeyRow[];
  view: "list" | "table";
  ci: CiRule[];
  connections: VaultConnection[];
  onOpen: (id: string) => void;
}) {
  if (view === "list")
    return (
      <ul className="key-cards">
        {rows.map((row) => (
          <li key={row.id}>
            <button
              type="button"
              className="key-card"
              onClick={() => onOpen(row.id)}
            >
              <span className="row-between">
                <strong className="mono break">{row.name}</strong>
                <StateBadge state={keyState(row, connections, true)} />
              </span>
              <span className="subtle">{row.vault}</span>
              {row.rules.length === 0 && (
                <span className="subtle">No agent can use this key yet</span>
              )}
              {row.rules.map((rule) => (
                <span key={rule.alias} className="subtle break">
                  {`Agents call it ${rule.alias} · ${rule.methods.join(", ")} on ${rule.domains.join(", ")}`}
                  {ciFor(rule, ci).length > 0 && " · CI too"}
                </span>
              ))}
            </button>
          </li>
        ))}
      </ul>
    );
  return (
    <div className="table-wrap">
      <table className="table key-table">
        <thead>
          <tr>
            <th>Key</th>
            <th>Vault</th>
            <th>Agents call it</th>
            <th>Website</th>
            <th>Methods</th>
            <th>Paths</th>
            <th>CI</th>
            <th>Status</th>
          </tr>
        </thead>
        <tbody>
          {rows.flatMap((row) =>
            (row.rules.length ? row.rules : [null]).map((rule) => (
              <tr key={row.id + (rule?.alias ?? "")}>
                <td>
                  <button
                    type="button"
                    className="link-btn mono"
                    onClick={() => onOpen(row.id)}
                  >
                    {row.name}
                  </button>
                </td>
                <td>{row.vault}</td>
                {rule ? (
                  <>
                    <td>
                      <code className="code-inline">{rule.alias}</code>
                    </td>
                    <td className="break">{rule.domains.join(", ")}</td>
                    <td>{rule.methods.join(", ")}</td>
                    <td className="mono break">
                      {rule.paths.length
                        ? rule.paths.map((path) => <div key={path}>{path}</div>)
                        : "Any"}
                    </td>
                    <td>{ciFor(rule, ci).length ? "Yes" : "No"}</td>
                  </>
                ) : (
                  <td colSpan={5} className="subtle">
                    Not set up
                  </td>
                )}
                <td>
                  <StateBadge
                    state={rule ? ruleState(rule, connections, true) : "none"}
                  />
                </td>
              </tr>
            )),
          )}
        </tbody>
      </table>
    </div>
  );
}
