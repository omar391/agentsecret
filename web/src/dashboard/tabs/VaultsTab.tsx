import type { AppController } from "../../app/useAppController";
import { PROVIDER_LABELS } from "../../app/types";
import { useEffect, useState } from "react";
import { CheckCircle } from "lucide-react";
import { ConfirmDialog } from "../../ui/ConfirmDialog";
import { buildKeyRows } from "../keys/model";
import { Modal } from "../../ui/Modal";
import { PageHeader } from "../PageHeader";

export function VaultsTab({ c }: { c: AppController }) {
  const {
    bwsToken,
    clearVaultCredentialDraft,
    companionProfileId,
    connectUrl,
    connectVault,
    connectionAlias,
    handleSaveVault,
    opToken,
    policies,
    refreshKeys,
    refreshPolicies,
    refreshVaultConnections,
    replaceConnectionId,
    savedKeys,
    serviceAccountVaultId,
    setBwsToken,
    setCompanionProfileId,
    setConnectUrl,
    setConnectVault,
    setConnectionAlias,
    setDashboardNotice,
    setOpToken,
    setReplaceConnectionId,
    setServiceAccountVaultId,
    setVaultSaveStatus,
    setVaultProvider,
    vaultConnections,
    vaultConnectionsLoaded,
    vaultProvider,
    vaultSaveStatus,
  } = c;
  const [pendingDisconnect, setPendingDisconnect] = useState<{
    id: string;
    alias: string;
  } | null>(null);
  const disconnect = async (id: string) => {
    try {
      const res = await fetch(
        `/api/user/vault-connections?id=${encodeURIComponent(id)}`,
        { method: "DELETE" },
      );
      if (!res.ok) throw new Error();
      await refreshVaultConnections();
      await refreshPolicies();
      await refreshKeys();
    } catch {
      setDashboardNotice("The vault could not be disconnected. Try again.");
    }
  };
  const [adding, setAdding] = useState(false);
  const open = adding || Boolean(replaceConnectionId);
  const close = () => {
    setAdding(false);
    clearVaultCredentialDraft();
    setVaultSaveStatus(null);
  };
  useEffect(() => {
    if (vaultSaveStatus === "success") setAdding(false);
  }, [vaultSaveStatus]);
  const keyCount = (id: string) =>
    buildKeyRows(savedKeys, policies, vaultConnections).filter(
      (row) => row.connectionId === id,
    ).length;
  return (
    <>
      <PageHeader
        title="Vaults"
        description="Where your keys are stored. A key is read only when a rule allows a request."
        actions={
          <button
            type="button"
            className="btn btn-primary"
            onClick={() => {
              clearVaultCredentialDraft();
              setVaultSaveStatus(null);
              setAdding(true);
            }}
          >
            Add vault
          </button>
        }
      />
      {vaultSaveStatus === "success" && (
        <p className="notice notice-success" role="status">
          <CheckCircle size={15} /> Vault connected. Its credentials are stored
          encrypted.
        </p>
      )}
      {open && (
        <Modal
          title={replaceConnectionId ? "Replace credentials" : "Add vault"}
          description="Tokens are encrypted before they are stored. Service-account tokens and password-manager profiles stay on your computer."
          onClose={close}
        >
          <form className="stack" onSubmit={handleSaveVault}>
            <label className="field">
              Name
              <input
                className="input"
                value={connectionAlias}
                onChange={(e) => setConnectionAlias(e.target.value)}
                maxLength={64}
                required
                autoComplete="off"
                placeholder="work"
              />
            </label>
            <label className="field">
              Type
              <select
                className="select"
                aria-label="Vault type"
                value={vaultProvider}
                onChange={(e) => setVaultProvider(e.target.value as any)}
              >
                <option value="bitwarden_secrets">
                  Bitwarden Secrets Manager
                </option>
                <option value="bitwarden_password">
                  Bitwarden Password Manager (needs the companion on your
                  computer)
                </option>
                <option value="onepassword_service_account">
                  1Password service account (needs the companion on your
                  computer)
                </option>
                <option value="lastpass">
                  LastPass (needs the companion on your computer)
                </option>
                {replaceConnectionId && vaultProvider === "onepassword" && (
                  <option value="onepassword">
                    1Password Connect (existing connection)
                  </option>
                )}
              </select>
            </label>

            {/* Bitwarden Secrets Manager */}
            {vaultProvider === "bitwarden_secrets" && (
              <div className="stack-sm">
                <label className="field">
                  Machine account access token
                  <input
                    className="input input-mono"
                    type="password"
                    autoComplete="off"
                    value={bwsToken}
                    onChange={(e) => setBwsToken(e.target.value)}
                  />
                </label>
                <p className="subtle">
                  The machine account needs no project. New keys go to its only
                  project, otherwise to one named agentsecret, which AgentSecret
                  creates when needed.
                </p>
              </div>
            )}

            {vaultSaveStatus === "error" && (
              <p className="notice notice-error" role="alert">
                Vault connection was not saved. Check the access token, that the
                provider is reachable, and the server keyring.
              </p>
            )}
            {["bitwarden_password", "lastpass"].includes(vaultProvider) && (
              <div className="card-flat">
                <div className="label">Local companion profile</div>
                <label className="field">Profile ID</label>
                <input
                  className="input input-mono"
                  type="text"
                  value={companionProfileId}
                  onChange={(e) => setCompanionProfileId(e.target.value)}
                  placeholder="bitwarden-work or lastpass-test"
                />
              </div>
            )}

            {vaultProvider === "onepassword_service_account" && (
              <label className="field">
                1Password vault ID
                <input
                  className="input"
                  value={serviceAccountVaultId}
                  onChange={(e) => setServiceAccountVaultId(e.target.value)}
                  required
                  autoComplete="off"
                />
              </label>
            )}
            {vaultProvider === "onepassword" && replaceConnectionId && (
              <>
                <label className="field">
                  1Password Connect access token
                  <input
                    className="input"
                    type="password"
                    value={opToken}
                    onChange={(e) => setOpToken(e.target.value)}
                    required
                  />
                </label>
                <label className="field">
                  Connect server HTTPS URL
                  <input
                    className="input"
                    type="url"
                    value={connectUrl}
                    onChange={(e) => setConnectUrl(e.target.value)}
                    required
                  />
                </label>
                <label className="field">
                  Vault ID
                  <input
                    className="input"
                    value={connectVault}
                    onChange={(e) => setConnectVault(e.target.value)}
                    required
                  />
                </label>
              </>
            )}
            <button type="submit" className="btn btn-primary btn-block">
              {replaceConnectionId ? "Replace credentials" : "Connect vault"}
            </button>
          </form>
        </Modal>
      )}

      <section className="card stack" aria-label="Connected vaults">
        {!vaultConnectionsLoaded ? (
          <div className="stack-sm" aria-busy="true">
            <span className="sr-only">Loading vault connections…</span>
            <div className="skeleton" style={{ width: "70%" }} />
            <div className="skeleton" style={{ width: "45%" }} />
          </div>
        ) : vaultConnections.length === 0 ? (
          <p className="empty-state">
            <strong>No vaults yet.</strong>
            Add one to start saving keys.
          </p>
        ) : (
          <ul className="list">
            {vaultConnections.map((connection) => (
              <li key={connection.id} className="list-item">
                <div className="stack-sm" style={{ gap: 4, minWidth: 0 }}>
                  <strong className="break">{connection.alias}</strong>
                  <span className="subtle">
                    {`${PROVIDER_LABELS[connection.provider] ?? connection.provider} · ${keyCount(connection.id)} ${keyCount(connection.id) === 1 ? "key" : "keys"}`}
                  </span>
                </div>
                <div className="row" style={{ gap: 8 }}>
                  <button
                    className="btn btn-secondary btn-sm"
                    type="button"
                    onClick={() => {
                      clearVaultCredentialDraft();
                      setReplaceConnectionId(connection.id);
                      setConnectionAlias(connection.alias);
                      setVaultProvider(
                        connection.provider === "onepassword-connect"
                          ? "onepassword"
                          : connection.provider === "bitwarden-password-manager"
                            ? "bitwarden_password"
                            : connection.provider ===
                                "onepassword-service-account"
                              ? "onepassword_service_account"
                              : connection.provider === "lastpass"
                                ? "lastpass"
                                : "bitwarden_secrets",
                      );
                    }}
                  >
                    Replace credentials
                  </button>
                  <button
                    className="btn btn-danger btn-sm"
                    type="button"
                    onClick={() =>
                      setPendingDisconnect({
                        id: connection.id,
                        alias: connection.alias,
                      })
                    }
                  >
                    Disconnect
                  </button>
                </div>
              </li>
            ))}
          </ul>
        )}
        <p className="subtle">
          Replacing or disconnecting a vault pauses the access rules that use it
          until you turn them back on.
        </p>
      </section>
      {pendingDisconnect && (
        <ConfirmDialog
          title={"Disconnect " + pendingDisconnect.alias + "?"}
          body="Access rules that use this vault stop working. The stored credentials are deleted from AgentSecret; your keys stay in the vault."
          confirmLabel="Disconnect vault"
          onCancel={() => setPendingDisconnect(null)}
          onConfirm={() => disconnect(pendingDisconnect.id)}
        />
      )}
    </>
  );
}
