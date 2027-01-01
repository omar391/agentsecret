import type { ReactNode } from "react";
import type { AppController } from "../app/useAppController";
import type { DashboardTab } from "../app/types";
import { Code2, Database, Key, List, Shield } from "lucide-react";

export const NAV_ITEMS: {
  id: DashboardTab;
  label: string;
  icon: ReactNode;
}[] = [
  { id: "keys", label: "Keys", icon: <Key size={18} /> },
  { id: "vaults", label: "Vaults", icon: <Database size={18} /> },
  { id: "connect", label: "Connect", icon: <Code2 size={18} /> },
  { id: "activity", label: "Activity", icon: <List size={18} /> },
];

/** A left rail on wide screens and a bottom tab bar on phones. */
export function Sidebar({ c }: { c: AppController }) {
  const { activeTab, setActiveTab, setView } = c;
  return (
    <aside className="sidebar" aria-label="Dashboard navigation">
      <button
        type="button"
        className="brand sidebar-brand"
        onClick={() => setView("landing")}
        aria-label="AgentSecret public site"
      >
        <span className="brand-mark">
          <Shield size={16} strokeWidth={2.4} />
        </span>
        AgentSecret
      </button>
      <nav className="sidebar-section">
        {NAV_ITEMS.map((item) => (
          <button
            key={item.id}
            type="button"
            className="nav-item"
            aria-current={activeTab === item.id ? "page" : undefined}
            onClick={() => setActiveTab(item.id)}
          >
            {item.icon}
            {item.label}
          </button>
        ))}
      </nav>
    </aside>
  );
}
