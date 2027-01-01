import { AlertTriangle, X } from "lucide-react";
import { SignInModal } from "./landing/SignInModal";
import { OnboardingForm } from "./dashboard/OnboardingForm";
import { LandingPage } from "./landing/LandingPage";
import { Sidebar } from "./dashboard/Sidebar";
import { TopBar } from "./dashboard/TopBar";
import { AuthGate } from "./dashboard/AuthGate";
import { KeysTab } from "./dashboard/tabs/KeysTab";
import { VaultsTab } from "./dashboard/tabs/VaultsTab";
import { ConnectTab } from "./dashboard/tabs/ConnectTab";
import { AuditTab } from "./dashboard/tabs/AuditTab";
import { DeveloperTab } from "./dashboard/tabs/DeveloperTab";
import { useAppController } from "./app/useAppController";

export default function App() {
  const c = useAppController();
  const {
    view,
    activeTab,
    user,
    isLoadingUser,
    showAuthModal,
    dashboardNotice,
    setDashboardNotice,
  } = c;

  const notice = dashboardNotice && (
    <div role="alert" className="notice notice-error" style={{ margin: 0 }}>
      <AlertTriangle size={16} />
      <div className="notice-body">{dashboardNotice}</div>
      <button
        type="button"
        className="btn btn-ghost btn-icon btn-sm"
        aria-label="Dismiss notice"
        onClick={() => setDashboardNotice(null)}
      >
        <X size={14} />
      </button>
    </div>
  );

  return (
    <div className="app-root">
      {showAuthModal && <SignInModal c={c} />}

      {view === "landing" && (
        <>
          <p className="status-banner">
            Strict broker profile: Bitwarden and 1Password service accounts,
            with owner-approved local companions for password-manager stores.
            Agent credentials require DPoP. Billing is disabled.
          </p>
          {notice && (
            <div className="container" style={{ paddingTop: 16 }}>
              {notice}
            </div>
          )}
          <LandingPage c={c} />
        </>
      )}

      {view === "dashboard" && !user && (
        <AuthGate c={c} loading={isLoadingUser} />
      )}

      {view === "dashboard" && user && (
        <div className="app-shell">
          <Sidebar c={c} />
          <main className="app-main">
            <TopBar c={c} />
            <div className="app-content">
              {notice}
              {user.onboarding && !user.onboarding.complete && (
                <OnboardingForm c={c} />
              )}
              {activeTab === "keys" && <KeysTab c={c} />}
              {activeTab === "vaults" && <VaultsTab c={c} />}
              {activeTab === "connect" && <ConnectTab c={c} />}
              {activeTab === "activity" && <AuditTab c={c} />}
              {activeTab === "developer" && <DeveloperTab c={c} />}
            </div>
          </main>
        </div>
      )}
    </div>
  );
}
