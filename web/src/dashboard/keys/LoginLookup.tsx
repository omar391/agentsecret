import type { AppController } from "../../app/useAppController";
import type { Rule } from "../../app/types";

/** The pinned login locator of an existing 1Password Connect alias. */
export function LoginLookup({ c, rule }: { c: AppController; rule: Rule }) {
  const {
    editLoginEnabled,
    editLoginFieldPath,
    editLoginTitle,
    editLoginUris,
    editLoginUsername,
    editingLoginAlias,
    handleUpdateLoginLocator,
    setEditLoginEnabled,
    setEditLoginFieldPath,
    setEditLoginTitle,
    setEditLoginUris,
    setEditLoginUsername,
    setEditingLoginAlias,
    vaultConnections,
  } = c;
  const connect = vaultConnections.some(
    (connection) =>
      connection.id === rule.connectionId &&
      connection.provider === "onepassword-connect",
  );
  if (!connect || !rule.secretId) return null;
  if (editingLoginAlias !== rule.alias)
    return (
      <button
        className="btn btn-ghost btn-sm"
        type="button"
        onClick={() => {
          setEditingLoginAlias(rule.alias);
          const selector = rule.findSelector;
          const enabled = selector?.kind === "login_lookup";
          setEditLoginEnabled(enabled);
          setEditLoginTitle(enabled ? selector.title : "");
          setEditLoginUsername(enabled ? selector.username || "" : "");
          setEditLoginUris(enabled ? (selector.uris || []).join("\n") : "");
          setEditLoginFieldPath(enabled ? selector.fieldPath || "" : "");
        }}
      >
        {rule.findSelector?.kind === "login_lookup"
          ? "Edit login lookup"
          : "Configure login lookup"}
      </button>
    );
  return (
    <form
      aria-label={`Edit login lookup ${rule.alias}`}
      onSubmit={handleUpdateLoginLocator}
      className="stack-sm"
    >
      <label className="check">
        <input
          type="checkbox"
          checked={editLoginEnabled}
          onChange={(event) => setEditLoginEnabled(event.target.checked)}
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
              onChange={(event) => setEditLoginTitle(event.target.value)}
              maxLength={128}
              required
            />
          </label>
          <label className="field">
            Exact username
            <input
              className="input"
              value={editLoginUsername}
              onChange={(event) => setEditLoginUsername(event.target.value)}
              maxLength={512}
              required
            />
          </label>
          <label className="field">
            Exact item URLs (one per line)
            <textarea
              className="textarea"
              value={editLoginUris}
              onChange={(event) => setEditLoginUris(event.target.value)}
              rows={3}
              required
            />
          </label>
          <label className="field">
            Exact password field label (optional)
            <input
              className="input"
              value={editLoginFieldPath}
              onChange={(event) => setEditLoginFieldPath(event.target.value)}
              maxLength={256}
            />
          </label>
        </>
      )}
      <p className="subtle">
        Updating this policy invalidates existing agent grants. Those agents
        must consent again.
      </p>
      <div className="row">
        <button className="btn btn-secondary btn-sm" type="submit">
          Save locator
        </button>
        <button
          className="btn btn-ghost btn-sm"
          type="button"
          onClick={() => setEditingLoginAlias(null)}
        >
          Cancel
        </button>
      </div>
    </form>
  );
}
