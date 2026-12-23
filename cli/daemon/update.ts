/**
 * Replaces the programs, and gives up the page's address whenever its ports were or will be free.
 *
 * While a port is free, another program can serve the page's address and leave scripts there. So
 * the old passkey and address go before launchd lets go of the ports, and the new address is written
 * just before launchd takes them again. Stopped at any point, even by a restart of the Mac, the old
 * pair never comes back; running the update again finishes the job.
 */
import { existsSync, readFileSync } from "node:fs";
import {
  configText,
  copyPrograms,
  launchdPlist,
  quiet,
  type Admin,
} from "./admin";
import { newPageHost, portsLost, type Settings } from "./config";
import { LABEL, PLIST, ROOT } from "./paths";

/** What is true on this Mac now. Tests supply their own. */
export interface PortFacts {
  /** The daemon answers, so launchd gave it every socket this time. */
  answering: boolean;
  /** Launchd once failed to give it a socket under this address. */
  lost: boolean;
  /** The service definition in place. */
  plist: string | null;
  loaded: boolean;
}

export const portFacts = (answering: boolean): PortFacts => ({
  answering,
  lost: portsLost(`${ROOT}/state`),
  plist: existsSync(PLIST) ? readFileSync(PLIST, "utf8") : null,
  loaded: quiet("/bin/launchctl", ["print", `system/${LABEL}`]).status === 0,
});

/** Whether launchd has held the ports all along and can go on doing so through an update. */
export const portsStayHeld = (settings: Settings, facts: PortFacts): boolean =>
  Boolean(settings.pageHost) &&
  facts.answering &&
  !facts.lost &&
  facts.loaded &&
  facts.plist === launchdPlist();

export interface UpdateInput {
  from: string;
  token?: string;
  settings: Settings;
  held: boolean;
  /** The daemon's group, which may read the settings. */
  gid: number;
}

export function update(admin: Admin, input: UpdateInput): void {
  const { from, token, settings, held, gid } = input;
  const configFile = `${ROOT}/config/config.json`;
  const service = `system/${LABEL}`;
  if (!held) {
    admin.say(
      "The ports were free or will be for a moment, so the page gets a new address and needs a new passkey.",
    );
    admin.run("/bin/rm", "-f", `${ROOT}/config/passkey.json`);
    const { pageHost: _, ...rest } = settings;
    admin.write(configFile, configText(rest), 0o640, gid);
    admin.attempt("/bin/launchctl", "bootout", service);
    admin.waitUntilUnloaded(service);
  }
  admin.say("Replace the programs");
  copyPrograms(admin, from);
  if (token) admin.write(`${ROOT}/config/bws-token`, token, 0o640, gid);
  if (held) {
    admin.run("/bin/launchctl", "kickstart", "-k", service);
    return;
  }
  admin.say("Start the service under the new address");
  admin.write(PLIST, launchdPlist(), 0o644);
  const pageHost = newPageHost();
  admin.write(configFile, configText({ ...settings, pageHost }), 0o640, gid);
  admin.run("/bin/rm", "-f", `${ROOT}/state/ports-lost`);
  admin.run("/bin/launchctl", "bootstrap", "system", PLIST);
}
