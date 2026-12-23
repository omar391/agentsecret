/** Fixed places and pinned programs. Nothing here can be changed by a flag or the environment. */
export const ROOT = "/Library/AgentSecret";
export const ACCOUNT = "_agentsecret";
export const ACCOUNT_NOTE = "AgentSecret daemon";
export const LABEL = "com.astronlab.agentsecret";
export const PLIST = `/Library/LaunchDaemons/${LABEL}.plist`;
export const CONTROL_SOCKET = `${ROOT}/run/control.sock`;
export const PAGE_PORT = 47640;
export const PROXY_PORT = 47641;

/** Official macOS arm64 builds. Update the version and hash together, from the publisher's list. */
export const NODE = {
  version: "26.15.1",
  sha256: "7bc30ef77e903a8c55b5a37593066215598f18069d0f054d4b90db5011749470",
};
export const BWS = {
  version: "2.1.0",
  sha256: "2ab334434f09c1d4f3dcd4266661208cfc317c246fae02896163a1d93633aff8",
};
