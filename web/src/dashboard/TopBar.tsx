import { useState } from "react";
import type { AppController } from "../app/useAppController";
import { Shield } from "lucide-react";
import { ConfirmDialog } from "../ui/ConfirmDialog";
import { Modal } from "../ui/Modal";

function initials(name: string | undefined, fallback: string): string {
  const source = (name || fallback || "?").trim();
  const parts = source.split(/\s+/).filter(Boolean);
  const letters =
    parts.length > 1
      ? parts[0][0] + parts[parts.length - 1][0]
      : source.slice(0, 2);
  return letters.toUpperCase();
}

export function TopBar({ c }: { c: AppController }) {
  const { handleLogout, handleRevokeAllSessions, setActiveTab, setView, user } =
    c;
  const [open, setOpen] = useState(false);
  const [confirmRevoke, setConfirmRevoke] = useState(false);
  if (!user) return null;
  return (
    <header className="topbar">
      <button
        type="button"
        className="brand topbar-brand"
        onClick={() => setView("landing")}
        aria-label="AgentSecret public site"
      >
        <span className="brand-mark">
          <Shield size={16} strokeWidth={2.4} />
        </span>
        AgentSecret
      </button>
      <button
        type="button"
        className="avatar account-button"
        aria-label="Account"
        onClick={() => setOpen(true)}
      >
        {initials(user.name, user.id)}
      </button>
      {open && (
        <Modal
          title={user.name || "Your account"}
          description={user.email || undefined}
          onClose={() => setOpen(false)}
        >
          <div className="stack">
            {user.quotaLimit > 0 && (
              <p className="small">
                {`${user.quotaUsed.toLocaleString()} of ${user.quotaLimit.toLocaleString()} requests used this month`}
              </p>
            )}
            <button
              type="button"
              className="btn btn-secondary btn-block"
              onClick={() => {
                setOpen(false);
                setActiveTab("developer");
              }}
            >
              Developer tools
            </button>
            <a
              className="btn btn-secondary btn-block"
              href="/source.tar.gz"
              download
            >
              Source code
            </a>
            <button
              type="button"
              className="btn btn-secondary btn-block"
              onClick={handleLogout}
            >
              Sign out
            </button>
            <button
              type="button"
              className="btn btn-danger btn-block"
              onClick={() => setConfirmRevoke(true)}
            >
              Sign out everywhere
            </button>
          </div>
        </Modal>
      )}
      {confirmRevoke && (
        <ConfirmDialog
          title="Sign out everywhere?"
          body="This signs out every browser and agent login for this account and cancels outstanding grants. You will need to sign in again."
          confirmLabel="Revoke all sessions"
          onCancel={() => setConfirmRevoke(false)}
          onConfirm={handleRevokeAllSessions}
        />
      )}
    </header>
  );
}
