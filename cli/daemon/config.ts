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
import { existsSync, renameSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { readJson } from "./enrolment";
import type { WorkerDeploy, WorkerDeposit } from "./worker";
import { PAGE_PORT } from "./paths";

export interface DaemonConfig {
  workerDeposit?: WorkerDeposit;
  workerDeploy?: WorkerDeploy;
  ownerUid: number;
  ownerName: string;
  /** Absent means Bitwarden's own default. */
  bwsServer?: string;
  pageHost: string;
}

export const newPageHost = () => `${randomBytes(16).toString("hex")}.localhost`;

export const pageOrigin = (host: string, port = PAGE_PORT) =>
  `http://${host}:${port}`;

/** The settings without the address, which an update takes away before it lets go of the ports. */
export type Settings = Omit<DaemonConfig, "pageHost"> & { pageHost?: string };

export function readSettings(configDir: string): Settings {
  const config = readJson(
    join(configDir, "config.json"),
  ) as Partial<DaemonConfig> | null;
  if (
    !Number.isInteger(config?.ownerUid) ||
    typeof config?.ownerName !== "string" ||
    (config.pageHost !== undefined &&
      !/^[0-9a-f]{32}\.localhost$/.test(String(config.pageHost))) ||
    (config.bwsServer !== undefined && typeof config.bwsServer !== "string")
  )
    throw new Error("daemon_config_invalid");
  return config as Settings;
}

export function readConfig(configDir: string): DaemonConfig {
  const settings = readSettings(configDir);
  if (!settings.pageHost) throw new Error("daemon_config_invalid");
  return settings as DaemonConfig;
}

/**
 * "Ports lost": launchd could not give the daemon one of its ports, so another program may have
 * served the page's address. The mark outlives restarts, and only an update, which also changes
 * the address, removes it. A spare file made earlier is renamed, because that still works on a disk
 * that some program has filled up.
 */
const LOST = "ports-lost";
const SPARE = "ports-lost.spare";
export const portsLost = (stateDir: string) => existsSync(join(stateDir, LOST));
export function markPortsLost(stateDir: string): void {
  try {
    renameSync(join(stateDir, SPARE), join(stateDir, LOST));
  } catch {
    writeFileSync(join(stateDir, LOST), "", { flush: true });
  }
}
export const prepareMark = (stateDir: string) =>
  writeFileSync(join(stateDir, SPARE), "");
