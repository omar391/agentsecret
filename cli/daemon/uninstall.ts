/** Removes everything install made. It must finish whatever goes wrong on the way. */
import { existsSync } from "node:fs";
import { existingParts, quiet, type Admin } from "./admin";
import { ACCOUNT, ACCOUNT_NOTE, LABEL, PLIST, ROOT } from "./paths";

/** What an uninstall looks up on this Mac. Tests supply their own. */
export interface Traces {
  /** The hidden user's number, only if install made that user. */
  accountId(): string | undefined;
  /** User and group records that install made. */
  records(): string[];
  /** Folders macOS made for that user under /private/var/folders. */
  systemFolders(id: string): string[];
  parts(): string[];
}

const thisMac: Traces = {
  accountId() {
    const read = [".", "-read", `/Users/${ACCOUNT}`, "UniqueID", "RealName"];
    const record = quiet("/usr/bin/dscl", read).stdout;
    const id = /^UniqueID: (4\d\d)$/m.exec(record)?.[1];
    return record.includes(ACCOUNT_NOTE) ? id : undefined;
  },
  records: () =>
    [`/Users/${ACCOUNT}`, `/Groups/${ACCOUNT}`].filter((path) =>
      quiet("/usr/bin/dscl", [".", "-read", path, "RealName"]).stdout.includes(
        ACCOUNT_NOTE,
      ),
    ),
  systemFolders(id) {
    const where = ["/private/var/folders", "-mindepth", "2", "-maxdepth", "2"];
    const found = quiet("/usr/bin/find", [...where, "-type", "d", "-user", id]);
    return found.stdout.split("\n").filter(Boolean);
  },
  parts: existingParts,
};

/**
 * No step may stop the ones after it. Secrets go first. The programs go last, so that the same
 * command can be run again if this one was interrupted.
 */
export function uninstall(admin: Admin, traces: Traces = thisMac): void {
  const id = traces.accountId();
  const folders = id ? traces.systemFolders(id) : [];
  admin.say("1. Stop the service");
  admin.attempt("/bin/launchctl", "bootout", `system/${LABEL}`);
  if (id) admin.attempt("/usr/bin/pkill", "-9", "-u", id);
  admin.say("2. Remove the token and everything else the daemon stored");
  for (const name of ["config", "state", "client", "run"])
    admin.attempt("/bin/rm", "-rf", `${ROOT}/${name}`);
  admin.say("3. Remove the service definition, the account and the programs");
  admin.attempt("/bin/rm", "-f", PLIST);
  for (const folder of folders) admin.attempt("/bin/rm", "-rf", folder);
  for (const record of traces.records())
    admin.attempt("/usr/bin/dscl", ".", "-delete", record);
  admin.attempt("/bin/rm", "-rf", ROOT);
  if (admin.dry) return;

  const kept = folders.filter((folder) => existsSync(folder));
  if (kept.length)
    admin.say(
      `macOS protects its own caches for the removed user, even from root, and kept: ${kept.join(", ")}. The daemon never stored anything there.`,
    );
  const left = traces.parts();
  if (left.length)
    throw new Error(
      `Still there: ${left.join(", ")}. Run the uninstall again.`,
    );
  admin.say(
    "Removed. Now revoke the machine account's access token in Bitwarden.",
  );
}
