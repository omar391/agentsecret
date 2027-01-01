import type { AppController } from "../../app/useAppController";
import { PROVIDER_LABELS } from "../../app/types";

export function SaveSecretForm({ c }: { c: AppController }) {
  const {
    compareRequestVersion,
    compareStatus,
    deleteConfirmed,
    ensureStatus,
    handleCompareSecret,
    handleEnsureSecret,
    handleSaveSecret,
    saveConnectionId,
    saveMode,
    saveReference,
    saveStatus,
    saveTitle,
    saveValue,
    setCompareStatus,
    setDeleteConfirmed,
    setEnsureStatus,
    setSaveConnectionId,
    setSaveMode,
    setSaveOperationId,
    setSaveReference,
    setSaveStatus,
    setSaveTitle,
    setSaveValue,
    setSavedReference,
    vaultConnections,
  } = c;
  // Only 1Password Connect can change or delete a key from here.
  const canEdit = vaultConnections.some(
    (connection) => connection.provider === "onepassword-connect",
  );
  return (
    <form
      aria-label="Save secret"
      onSubmit={handleSaveSecret}
      className="stack"
    >
      {canEdit && (
        <label className="field">
          Operation
          <select
            className="select"
            aria-label="Secret operation"
            value={saveMode}
            disabled={
              saveStatus === "saving" ||
              saveStatus === "unknown" ||
              compareStatus === "checking" ||
              ensureStatus === "checking" ||
              ensureStatus === "unknown"
            }
            onChange={(e) => {
              const mode = e.target.value as "create" | "update" | "delete";
              compareRequestVersion.current++;
              setCompareStatus("idle");
              setEnsureStatus("idle");
              setSaveMode(mode);
              setSaveOperationId("");
              setSavedReference("");
              setDeleteConfirmed(false);
              if (mode === "delete") setSaveValue("");
              setSaveStatus("idle");
            }}
            style={{ width: "100%" }}
          >
            <option value="create">Create a new secret</option>
            <option value="update">Update an exact field</option>
            <option value="delete">Delete an exact field</option>
          </select>
        </label>
      )}
      <label className="field">
        Vault
        <select
          className="select"
          aria-label="Destination connection"
          required
          value={saveConnectionId}
          disabled={
            saveStatus === "saving" ||
            saveStatus === "unknown" ||
            compareStatus === "checking" ||
            ensureStatus === "checking" ||
            ensureStatus === "unknown"
          }
          onChange={(e) => {
            compareRequestVersion.current++;
            setCompareStatus("idle");
            setEnsureStatus("idle");
            setSaveConnectionId(e.target.value);
            setSaveOperationId("");
            setSaveStatus("idle");
            setSavedReference("");
            setDeleteConfirmed(false);
          }}
          style={{ width: "100%" }}
        >
          <option value="">Choose a vault</option>
          {vaultConnections.map((connection) => {
            const canCreate =
              (connection.provider === "onepassword-connect" ||
                (connection.provider === "bitwarden" &&
                  saveMode === "create")) &&
              (saveMode === "delete"
                ? connection.capabilities?.delete === true
                : saveMode === "update"
                  ? connection.capabilities?.update === true
                  : connection.capabilities?.create === true);
            return (
              <option
                key={connection.id}
                value={connection.id}
                disabled={!canCreate}
              >
                {`${connection.alias} (${PROVIDER_LABELS[connection.provider] ?? connection.provider})${canCreate ? "" : " · cannot do this here"}`}
              </option>
            );
          })}
        </select>
      </label>

      {canEdit && saveConnectionId && (
        <p className="subtle">
          Destination vault is the vault configured for this connection. Create
          and update write one item/field; delete removes only the exact field
          and preserves its containing item and sibling fields.
        </p>
      )}

      {saveMode === "update" || saveMode === "delete" ? (
        <label className="field">
          {saveMode === "delete"
            ? "Exact field reference to delete"
            : "Exact field reference"}
          <input
            className="input"
            aria-label={
              saveMode === "delete"
                ? "Delete secret reference"
                : "Update secret reference"
            }
            value={saveReference}
            maxLength={1024}
            required
            autoComplete="off"
            disabled={
              saveStatus === "saving" ||
              saveStatus === "unknown" ||
              compareStatus === "checking" ||
              ensureStatus === "checking" ||
              ensureStatus === "unknown"
            }
            onChange={(e) => {
              compareRequestVersion.current++;
              setCompareStatus("idle");
              setEnsureStatus("idle");
              setSaveReference(e.target.value);
              setSaveOperationId("");
              setSavedReference("");
              setSaveStatus("idle");
              setDeleteConfirmed(false);
            }}
          />
        </label>
      ) : (
        <label className="field">
          Key name
          <input
            className="input"
            aria-label="Secret title"
            value={saveTitle}
            maxLength={128}
            required
            autoComplete="off"
            disabled={saveStatus === "saving" || saveStatus === "unknown"}
            onChange={(e) => setSaveTitle(e.target.value)}
          />
        </label>
      )}
      {saveMode !== "delete" && (
        <label className="field">
          Secret value
          <input
            className="input"
            aria-label="Secret value"
            type="password"
            value={saveValue}
            maxLength={8192}
            required
            autoComplete="new-password"
            disabled={
              saveStatus === "saving" ||
              saveStatus === "unknown" ||
              compareStatus === "checking" ||
              ensureStatus === "checking" ||
              ensureStatus === "unknown"
            }
            onChange={(e) => {
              compareRequestVersion.current++;
              setCompareStatus("idle");
              setEnsureStatus("idle");
              setSaveValue(e.target.value);
              setSavedReference("");
              setSaveStatus("idle");
            }}
          />
        </label>
      )}

      {saveMode === "update" && (
        <div style={{ display: "grid", gap: "8px" }}>
          <button
            type="button"
            disabled={
              compareStatus === "checking" ||
              ensureStatus === "checking" ||
              saveStatus === "saving" ||
              saveStatus === "unknown" ||
              !saveConnectionId ||
              !saveReference.trim() ||
              !saveValue ||
              !vaultConnections.find(
                (connection) =>
                  connection.id === saveConnectionId &&
                  connection.capabilities?.read === true,
              )
            }
            onClick={() => void handleCompareSecret()}
            className="btn btn-secondary"
            style={{ justifySelf: "start" }}
          >
            {compareStatus === "checking" ? "Comparing…" : "Compare privately"}
          </button>
          <p className="subtle">
            Owner-only comparison against the exact field. Compare privately
            never writes; Ensure field writes only when values differ, then
            verifies the update. Agents cannot call either operation.
          </p>
          {compareStatus === "match" && (
            <p className="notice notice-info" role="status">
              The entered value matches the field. No write was made.
            </p>
          )}
          {compareStatus === "different" && (
            <p className="notice notice-info" role="status">
              The entered value differs from the field. No write was made.
            </p>
          )}
          {compareStatus === "error" && (
            <p className="notice notice-error" role="alert">
              The value could not be compared with this field.
            </p>
          )}
          <button
            type="button"
            disabled={
              ensureStatus === "checking" ||
              compareStatus === "checking" ||
              saveStatus === "saving" ||
              !saveConnectionId ||
              !saveReference.trim() ||
              !saveValue ||
              !vaultConnections.find(
                (connection) =>
                  connection.id === saveConnectionId &&
                  connection.provider === "onepassword-connect" &&
                  connection.capabilities?.read === true &&
                  connection.capabilities?.update === true,
              )
            }
            onClick={() => void handleEnsureSecret()}
            className="btn btn-secondary"
            style={{ justifySelf: "start" }}
          >
            {ensureStatus === "checking"
              ? "Ensuring…"
              : ensureStatus === "unknown"
                ? "Retry ensure safely"
                : "Ensure field"}
          </button>
          {ensureStatus === "unchanged" && (
            <p className="notice notice-info" role="status">
              The field already matches. No write was made.
            </p>
          )}
          {ensureStatus === "updated" && (
            <p className="notice notice-info" role="status">
              The field differed, so it was updated and verified.
            </p>
          )}
          {ensureStatus === "unknown" && (
            <p className="notice notice-error" role="alert">
              The update outcome is unknown. Retry the same ensure operation to
              retrieve its receipt, or inspect the selected vault before
              starting another operation.
            </p>
          )}
          {ensureStatus === "error" && (
            <p className="notice notice-error" role="alert">
              The field could not be ensured. Check the selected connection and
              reference, then try again.
            </p>
          )}
        </div>
      )}

      {saveMode === "delete" && (
        <label className="check">
          <input
            aria-label="Confirm exact field deletion"
            type="checkbox"
            checked={deleteConfirmed}
            disabled={saveStatus === "saving" || saveStatus === "unknown"}
            onChange={(e) => setDeleteConfirmed(e.target.checked)}
          />
          I understand that this permanently removes the referenced field.
        </label>
      )}

      <button
        type="submit"
        disabled={
          saveStatus === "saving" ||
          compareStatus === "checking" ||
          ensureStatus === "checking" ||
          !saveConnectionId ||
          (saveMode === "update" || saveMode === "delete"
            ? !saveReference.trim()
            : !saveTitle.trim()) ||
          (saveMode !== "delete" && !saveValue) ||
          (saveMode === "delete" && !deleteConfirmed)
        }
        className="btn btn-primary btn-block"
      >
        {saveStatus === "saving"
          ? "Saving…"
          : saveStatus === "unknown"
            ? "Retry safely"
            : saveMode === "delete"
              ? "Delete field"
              : saveMode === "update"
                ? "Update field"
                : "Save key"}
      </button>
    </form>
  );
}
