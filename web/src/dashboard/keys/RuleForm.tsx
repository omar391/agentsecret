import type { AppController } from "../../app/useAppController";
import { PROVIDER_LABELS } from "../../app/types";
import { buildKeyRows } from "./model";

const METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE"];

/** What may use a key, and how: the dashboard's alias policy. */
export function RuleForm({
  c,
  pickKey,
  onSaved,
}: {
  c: AppController;
  pickKey: boolean;
  onSaved: (connectionId: string, secretId: string) => void;
}) {
  const {
    editingRule,
    handleAddPolicy,
    newAlias,
    newDesc,
    newDomains,
    newFindLoginEnabled,
    newFindLoginFieldPath,
    newFindLoginTitle,
    newFindLoginUris,
    newFindLoginUsername,
    newMethods,
    newPaths,
    newSecretId,
    newSecretWriteCreate,
    newSecretWriteDelete,
    newSecretWriteUpdate,
    policies,
    ruleError,
    savedKeys,
    selectedConnectionId,
    setNewAlias,
    setNewDesc,
    setNewDomains,
    setNewFindLoginEnabled,
    setNewFindLoginFieldPath,
    setNewFindLoginTitle,
    setNewFindLoginUris,
    setNewFindLoginUsername,
    setNewMethods,
    setNewPaths,
    setNewSecretId,
    setNewSecretWriteCreate,
    setNewSecretWriteDelete,
    setNewSecretWriteUpdate,
    setSelectedConnectionId,
    vaultConnections,
  } = c;
  const isConnect = vaultConnections.some(
    (connection) =>
      connection.id === selectedConnectionId &&
      connection.provider === "onepassword-connect",
  );
  const keys = buildKeyRows(savedKeys, policies, vaultConnections).filter(
    (row) => row.connectionId === selectedConnectionId && row.reference,
  );
  const listed = keys.some((row) => row.reference === newSecretId);
  const fixedKey = keys.find((row) => row.reference === newSecretId);
  const methods = newMethods
    .split(",")
    .map((method) => method.trim())
    .filter(Boolean);
  const toggle = (method: string) =>
    setNewMethods(
      (methods.includes(method)
        ? methods.filter((item) => item !== method)
        : [...methods, method]
      ).join(", "),
    );

  return (
    <form
      className="stack"
      aria-label="Access rule"
      onSubmit={async (event) => {
        if (await handleAddPolicy(event))
          onSaved(selectedConnectionId, newSecretId.trim());
      }}
    >
      {pickKey ? (
        <>
          <label className="field">
            Vault
            <select
              className="select"
              value={selectedConnectionId}
              onChange={(event) => {
                const id = event.target.value;
                setSelectedConnectionId(id);
                setNewSecretId("");
                if (
                  vaultConnections.find((item) => item.id === id)?.provider !==
                  "onepassword-connect"
                )
                  setNewFindLoginEnabled(false);
              }}
            >
              <option value="">Choose a vault</option>
              {vaultConnections.map((connection) => (
                <option key={connection.id} value={connection.id}>
                  {`${connection.alias} (${PROVIDER_LABELS[connection.provider] ?? connection.provider})`}
                </option>
              ))}
            </select>
          </label>
          {keys.length > 0 && (
            <label className="field">
              Key
              <select
                className="select"
                value={listed ? newSecretId : ""}
                onChange={(event) => setNewSecretId(event.target.value)}
              >
                {keys.map((row) => (
                  <option key={row.id} value={row.reference}>
                    {row.name}
                  </option>
                ))}
                <option value="">Another key (enter its ID)</option>
              </select>
            </label>
          )}
          {!listed && (
            <label className="field">
              Key ID in your vault
              <input
                className="input input-mono"
                value={newSecretId}
                onChange={(event) => setNewSecretId(event.target.value)}
                placeholder="Provider reference"
                autoComplete="off"
              />
              <span className="hint">
                A Bitwarden secret ID, or item#/fields/field for 1Password.
              </span>
            </label>
          )}
        </>
      ) : (
        <p className="small">
          {"For key "}
          <strong className="mono">{fixedKey?.name ?? newSecretId}</strong>
        </p>
      )}
      <label className="field">
        Name agents use
        <input
          className="input input-mono"
          id="rule-name"
          value={newAlias}
          readOnly={Boolean(editingRule)}
          onChange={(event) => setNewAlias(event.target.value.toUpperCase())}
          placeholder="MY_SERVICE_KEY"
          autoComplete="off"
        />
        <span className="hint">
          {editingRule
            ? "Agents know it by this name. To rename, remove it and add a new one."
            : "Agents and CI jobs ask for the key by this name."}
        </span>
      </label>
      <label className="field">
        Website it may call
        <input
          className="input input-mono"
          id="rule-domains"
          value={newDomains}
          onChange={(event) => setNewDomains(event.target.value)}
          placeholder="api.example.com"
          autoCapitalize="off"
        />
        <span className="hint">Separate several with commas.</span>
      </label>
      <div className="field" role="group" aria-label="Methods">
        <span className="label">Methods</span>
        <div className="row">
          {[
            ...METHODS,
            ...methods.filter((method) => !METHODS.includes(method)),
          ].map((method) => (
            <button
              key={method}
              type="button"
              className="chip"
              aria-pressed={methods.includes(method)}
              onClick={() => toggle(method)}
            >
              {method}
            </button>
          ))}
        </div>
      </div>
      <label className="field">
        Allowed paths
        <textarea
          className="textarea input-mono"
          aria-label="Allowed paths"
          rows={3}
          value={newPaths}
          onChange={(event) => setNewPaths(event.target.value)}
          placeholder={"/v1/items\n/v1/items/*"}
          autoCapitalize="off"
        />
        <span className="hint">
          {newPaths.trim()
            ? "One per line. * is one part of a path, ** is everything below. Start a line with ! to block it."
            : "Empty means every path on the website. Methods other than GET need a path."}
        </span>
      </label>
      <label className="field">
        Note (optional)
        <input
          className="input"
          id="rule-description"
          value={newDesc}
          onChange={(event) => setNewDesc(event.target.value)}
          placeholder="What it is for. Agents can read this."
        />
      </label>
      {isConnect && !editingRule && (
        <fieldset className="fieldset">
          <legend>Owner-pinned Connect login lookup</legend>
          <label className="check">
            <input
              type="checkbox"
              checked={newFindLoginEnabled}
              onChange={(event) => setNewFindLoginEnabled(event.target.checked)}
            />{" "}
            Allow lookup by this exact login locator
          </label>
          {newFindLoginEnabled && (
            <div className="stack-sm">
              <label className="field">
                Exact Connect item title
                <input
                  className="input"
                  value={newFindLoginTitle}
                  onChange={(event) => setNewFindLoginTitle(event.target.value)}
                  maxLength={128}
                  required
                />
              </label>
              <label className="field">
                Exact username
                <input
                  className="input"
                  value={newFindLoginUsername}
                  onChange={(event) =>
                    setNewFindLoginUsername(event.target.value)
                  }
                  maxLength={512}
                  required
                />
              </label>
              <label className="field">
                Exact item URLs (one per line)
                <textarea
                  className="textarea"
                  value={newFindLoginUris}
                  onChange={(event) => setNewFindLoginUris(event.target.value)}
                  rows={3}
                  required
                />
              </label>
              <label className="field">
                Exact password field label (optional)
                <input
                  className="input"
                  value={newFindLoginFieldPath}
                  onChange={(event) =>
                    setNewFindLoginFieldPath(event.target.value)
                  }
                  maxLength={256}
                />
              </label>
              <p className="subtle">
                Lookup searches only this exact title. The login's username, URL
                set, password field ID from the provider reference, and optional
                label are checked before a result is returned.
              </p>
            </div>
          )}
        </fieldset>
      )}
      {isConnect && (
        <fieldset className="fieldset">
          <legend>Agent vault write grant</legend>
          {(
            [
              [
                newSecretWriteCreate,
                setNewSecretWriteCreate,
                "Allow creating a secret in this connection",
              ],
              [
                newSecretWriteUpdate,
                setNewSecretWriteUpdate,
                "Allow updating this policy’s exact reference",
              ],
              [
                newSecretWriteDelete,
                setNewSecretWriteDelete,
                "Allow deleting this policy’s exact reference",
              ],
            ] as const
          ).map(([checked, set, label]) => (
            <label className="check" key={label}>
              <input
                type="checkbox"
                checked={checked}
                onChange={(event) => set(event.target.checked)}
              />{" "}
              {label}
            </label>
          ))}
          <p className="subtle">
            Write access is separately requested at CLI login and bound to this
            alias. No selection means read-only.
          </p>
        </fieldset>
      )}
      {editingRule && (
        <p className="subtle">
          Agents already connected to this name must be approved again.
        </p>
      )}
      {ruleError && (
        <p className="notice notice-error" role="alert">
          {ruleError}
        </p>
      )}
      <button type="submit" className="btn btn-primary btn-block">
        Save access
      </button>
    </form>
  );
}
