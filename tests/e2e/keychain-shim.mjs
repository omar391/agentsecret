// Preload for the packaged CLI in e2e tests: back the macOS `security` keychain calls with a file in
// AGENTSECRET_CONFIG_DIR so a test run never touches the real login keychain.
import child from "node:child_process";
import fs from "node:fs";
import { syncBuiltinESMExports } from "node:module";
import { join } from "node:path";

const store = join(process.env.AGENTSECRET_CONFIG_DIR, "shim-keychain.json");
const read = () =>
  fs.existsSync(store) ? JSON.parse(fs.readFileSync(store, "utf8")) : {};
const write = (value) =>
  fs.writeFileSync(store, JSON.stringify(value), { mode: 0o600 });
Object.defineProperty(process, "platform", { value: "darwin" });
child.execFileSync = (command, args, options) => {
  if (command !== "/usr/bin/security") throw new Error("unexpected command");
  const entries = read();
  if (args[0] === "-i") {
    const match = /-a "([^"]+)" -s "([^"]+)" -w "([^"]+)"/.exec(options.input);
    entries[match[1] + "|" + match[2]] = match[3];
    write(entries);
    return Buffer.alloc(0);
  }
  const key = args[args.indexOf("-a") + 1] + "|" + args[args.indexOf("-s") + 1];
  if (args[0] === "delete-generic-password") {
    delete entries[key];
    write(entries);
    return Buffer.alloc(0);
  }
  if (!(key in entries)) throw new Error("item not found");
  return entries[key] + "\n";
};
syncBuiltinESMExports();
