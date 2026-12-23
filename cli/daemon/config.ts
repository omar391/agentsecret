/**
 * The settings root wrote for the daemon, and the approval page's address.
 *
 * A browser keeps scripts, service workers and caches per address. Before the install, any program
 * can serve a well-known local address once and leave such things behind; afterwards the genuine
 * page at that address would run them. So root picks a random host name at install, and a new one
 * whenever launchd let go of the ports. Nobody can prepare an address they cannot guess, and once
 * it is known launchd already holds its port. Browsers send every `*.localhost` name to this Mac.
 */
import { randomBytes } from "node:crypto";
import { join } from "node:path";
import { readJson } from "./enrolment";
import { PAGE_PORT } from "./paths";

export interface DaemonConfig {
  ownerUid: number;
  ownerName: string;
  /** Absent means Bitwarden's own default. */
  bwsServer?: string;
  pageHost: string;
}

export const newPageHost = () => `${randomBytes(16).toString("hex")}.localhost`;

export const pageOrigin = (host: string, port = PAGE_PORT) =>
  `http://${host}:${port}`;

export function readConfig(configDir: string): DaemonConfig {
  const config = readJson(
    join(configDir, "config.json"),
  ) as Partial<DaemonConfig> | null;
  if (
    !Number.isInteger(config?.ownerUid) ||
    typeof config?.ownerName !== "string" ||
    typeof config.pageHost !== "string" ||
    !/^[0-9a-f]{32}\.localhost$/.test(config.pageHost) ||
    (config.bwsServer !== undefined && typeof config.bwsServer !== "string")
  )
    throw new Error("daemon_config_invalid");
  return config as DaemonConfig;
}
