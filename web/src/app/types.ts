export type ViewMode = "landing" | "dashboard";

export type DashboardTab =
  "keys" | "vaults" | "connect" | "activity" | "developer";

export const DASHBOARD_TABS: DashboardTab[] = [
  "keys",
  "vaults",
  "connect",
  "activity",
  "developer",
];

/** Tab names from earlier links and bookmarks. */
export const LEGACY_TABS: Record<string, DashboardTab> = {
  overview: "keys",
  secrets: "keys",
  policies: "keys",
  simulator: "keys",
  oauth: "connect",
  integrations: "connect",
  audit: "activity",
};

export interface UserSession {
  id: string;
  name: string;
  email: string;
  avatarUrl: string;
  provider: "github" | "google" | "customer";
  apiKey?: string;
  onboarding?: { complete: boolean; displayName: string | null };
  plan: "free" | "pro" | "enterprise" | "self-hosted";
  quotaUsed: number;
  quotaLimit: number;
}

export interface VaultConnection {
  id: string;
  alias: string;
  provider: string;
  revision: number;
  capabilities?: {
    read: boolean;
    create: boolean;
    update: boolean;
    conditionalUpdate: boolean;
    verifyAfterWrite: boolean;
    delete: boolean;
  };
}

export type ProviderMode =
  | "bitwarden-secrets-manager"
  | "bitwarden-password-manager"
  | "onepassword-connect"
  | "onepassword-service-account"
  | "lastpass";

export type ReleaseProviderMode =
  | "bitwarden-secrets-manager"
  | "bitwarden-password-manager"
  | "onepassword-service-account"
  | "lastpass";

export type PrivateInputRequest = {
  requestId: string;
  alias: string;
  intent: "create" | "update" | "ensure" | "delete";
  target: string;
  connectionId: string;
  expiresAt: number;
  status: "pending" | "fulfilling" | "unknown" | "saved";
};

export interface ProviderCapability {
  status: "implemented" | "requires-companion" | "unsupported";
  read: boolean;
  create: boolean;
  update: boolean;
  conditionalUpdate: boolean;
  verifyAfterWrite: boolean;
  delete: boolean;
  reason: string;
}

export const PROVIDER_MODE_LABELS: Record<ReleaseProviderMode, string> = {
  "bitwarden-secrets-manager": "Bitwarden Secrets Manager",
  "bitwarden-password-manager": "Bitwarden Password Manager",
  "onepassword-service-account": "1Password service account",
  lastpass: "LastPass",
};

export const PROVIDER_LABELS: Record<string, string> = {
  bitwarden: "Bitwarden Secrets Manager",
  "bitwarden-password-manager": "Bitwarden Password Manager",
  "onepassword-service-account": "1Password service account",
  "onepassword-connect": "1Password Connect",
  lastpass: "LastPass",
};

export interface FindSelector {
  kind?: string;
  title: string;
  username?: string;
  uris?: string[];
  fieldId?: string;
  fieldPath?: string;
}

/** An alias and what it may do, as the dashboard shows it. */
export interface Rule {
  alias: string;
  domains: string[];
  methods: string[];
  paths: string[];
  injectionType: string;
  desc: string;
  connectionId?: string;
  secretId?: string;
  connectionRevision?: number;
  findSelector?: FindSelector;
  /** Full replies on, or only some fields or the status. */
  responseFields?: string[] | "status_only" | "full_json";
  agentRelease?: boolean;
  /** The policy as the server sent it, so a save keeps what the form does not edit. */
  raw: Record<string, unknown>;
}

export interface SavedKey {
  connectionId: string;
  reference: string;
  name?: string;
  savedAt: number;
}

export interface CiRule {
  alias: string;
  workflow: string;
  ref: string;
  proxy: boolean;
  release: boolean;
}
