import { useEffect } from "react";
import type { AppController } from "../../app/useAppController";
import { SaveSecretForm } from "../secrets/SaveSecretForm";
import { Modal } from "../../ui/Modal";

/** Save a key into a vault; 1Password Connect connections can also change one here. */
export function AddKey({
  c,
  onClose,
  onAllow,
  onExisting,
}: {
  c: AppController;
  onClose: () => void;
  onAllow: (connectionId: string, secretId: string, keyName?: string) => void;
  onExisting: () => void;
}) {
  const {
    ensureStatus,
    saveConnectionId,
    saveMode,
    saveStatus,
    savedKeys,
    savedReference,
    setActiveTab,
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
  const canSave = vaultConnections.filter(
    (connection) =>
      (connection.provider === "onepassword-connect" ||
        (connection.provider === "bitwarden" && saveMode === "create")) &&
      (saveMode === "delete"
        ? connection.capabilities?.delete === true
        : saveMode === "update"
          ? connection.capabilities?.update === true
          : connection.capabilities?.create === true),
  );
  // With only one place to save to, there is nothing to choose.
  useEffect(() => {
    if (!saveConnectionId && canSave.length === 1)
      setSaveConnectionId(canSave[0].id);
  }, [saveConnectionId, canSave.length]);
  const close = () => {
    // A write whose outcome is unknown keeps its input, so it can be retried safely.
    if (
      saveStatus !== "saving" &&
      saveStatus !== "unknown" &&
      ensureStatus !== "checking" &&
      ensureStatus !== "unknown"
    ) {
      setSaveMode("create");
      setSaveStatus("idle");
      setCompareStatus("idle");
      setEnsureStatus("idle");
      setSaveOperationId("");
      setSaveTitle("");
      setSaveReference("");
      setSaveValue("");
      setSavedReference("");
      setDeleteConfirmed(false);
    }
    onClose();
  };
  const saved = savedKeys.find(
    (key) =>
      key.connectionId === saveConnectionId && key.reference === savedReference,
  );
  return (
    <Modal
      title="Add key"
      description="Saved straight into your vault. The value is never shown again."
      onClose={close}
    >
      <div className="stack">
        <SaveSecretForm c={c} />
        {canSave.length === 0 && (
          <div className="notice notice-warn" role="status">
            <div className="notice-body stack-sm">
              <span>
                {saveMode === "create"
                  ? "No connected vault can save keys here. Connect Bitwarden Secrets Manager first."
                  : `No connected vault can ${saveMode} keys here.`}
              </span>
              <button
                type="button"
                className="btn btn-secondary btn-sm"
                onClick={() => {
                  close();
                  setActiveTab("vaults");
                }}
              >
                Open Vaults
              </button>
            </div>
          </div>
        )}
        {saveStatus === "saved" && (
          <div className="notice notice-success" role="status">
            <div className="notice-body stack-sm">
              <strong>
                {saveMode === "delete"
                  ? "Secret field deleted"
                  : `Key ${saveMode === "update" ? "updated" : "created"}`}{" "}
                and verified.
              </strong>
              <div>{saveMode === "delete" ? "Deleted" : "Saved"} ID:</div>
              <code className="break">{savedReference}</code>
              {saveMode === "create" && (
                <button
                  type="button"
                  className="btn btn-primary btn-sm"
                  onClick={() => {
                    const reference = savedReference;
                    const name = saved?.name;
                    close();
                    onAllow(saveConnectionId, reference, name);
                  }}
                >
                  Allow access to it
                </button>
              )}
            </div>
          </div>
        )}
        {saveStatus === "error" && (
          <p className="notice notice-error" role="alert">
            The operation failed. Check the vault and the key, then try again.
          </p>
        )}
        {saveStatus === "unknown" && (
          <p className="notice notice-error" role="alert">
            The operation outcome is not confirmed. Retry safely to check the
            same operation, or look in the vault before starting a different
            one.
          </p>
        )}
        <button type="button" className="link-btn" onClick={onExisting}>
          Use a key already in your vault
        </button>
      </div>
    </Modal>
  );
}
