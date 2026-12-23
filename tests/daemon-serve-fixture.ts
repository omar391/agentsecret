/** The daemon in its own process, given its sockets the way launchd gives them. Used by daemon-service.test.ts. */
import { launchdSocket, serveOn, SOCKET_NAMES } from "../cli/daemon/serve";

const { options, library } = JSON.parse(process.argv[2]!) as {
  options: Parameters<typeof serveOn>[1];
  library: string;
};
const fds = Object.fromEntries(
  SOCKET_NAMES.map((name) => [name, launchdSocket(name, library)]),
);
serveOn(fds as Parameters<typeof serveOn>[0], options);
