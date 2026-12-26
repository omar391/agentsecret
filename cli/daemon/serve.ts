/**
 * Runs the daemon on sockets that launchd owns.
 *
 * launchd opens the ports before the daemon starts and keeps them open while it is down, so no
 * other program can take the approval page's address during a restart. Node has no API for this or
 * for the caller's user ID, so two system functions are called through Node's own `node:ffi`.
 */
import {
  createServer as createHttpServer,
  type RequestListener,
} from "node:http";
import { createServer, type Server, type Socket } from "node:net";
import { join } from "node:path";
import { createDaemon, type DaemonOptions } from "./daemon";
import { markPortsLost, portsLost, prepareMark, readConfig } from "./config";
import { PAGE_PORT, PROXY_PORT, ROOT } from "./paths";

const SYSTEM_LIBRARY = "/usr/lib/libSystem.B.dylib";
export const SOCKET_NAMES = [
  "PageV4",
  "PageV6",
  "ProxyV4",
  "ProxyV6",
  "Control",
] as const;

function ffi() {
  const loaded = process.getBuiltinModule("node:ffi");
  if (!loaded) throw new Error("node_ffi_missing");
  return loaded;
}

/** Ask launchd for the one listening socket of this name. */
export function launchdSocket(name: string, library = SYSTEM_LIBRARY): number {
  const { dlopen, getInt32 } = ffi();
  const { functions } = dlopen(library, {
    launch_activate_socket: {
      return: "i32",
      arguments: ["string", "buffer", "buffer"],
    },
  });
  const list = Buffer.alloc(8);
  const count = Buffer.alloc(8);
  const failed = functions.launch_activate_socket(name, list, count);
  if (failed !== 0 || count.readBigUInt64LE() !== 1n)
    throw new Error("launchd_socket_missing");
  return getInt32(list.readBigUInt64LE());
}

let getpeereid: ((fd: number, uid: Buffer, gid: Buffer) => number) | undefined;

/** The user ID behind a local connection, from the kernel. */
export function peerUid(socket: Socket): number {
  const fd = (socket as unknown as { _handle?: { fd?: number } })._handle?.fd;
  if (typeof fd !== "number" || fd < 0) throw new Error("caller_unknown");
  getpeereid ??= ffi().dlopen(SYSTEM_LIBRARY, {
    getpeereid: { return: "i32", arguments: ["i32", "buffer", "buffer"] },
  }).functions.getpeereid;
  const uid = Buffer.alloc(4);
  if (getpeereid(fd, uid, Buffer.alloc(4)) !== 0)
    throw new Error("caller_unknown");
  return uid.readUInt32LE();
}

const MAX_SILENT = 64;

/**
 * Keep silent connections from using up the places of real ones: when there are too many, the
 * oldest goes. Returns the function that says a connection has asked for something.
 */
function limitSilent(server: Server): (socket: Socket) => void {
  const silent = new Set<Socket>();
  server.on("connection", (socket: Socket) => {
    silent.add(socket);
    socket.once("close", () => silent.delete(socket));
    if (silent.size > MAX_SILENT) {
      const [oldest] = silent;
      silent.delete(oldest!);
      oldest!.destroy();
    }
  });
  return (socket) => silent.delete(socket);
}

export function serveOn(
  fds: Record<(typeof SOCKET_NAMES)[number], number>,
  options: DaemonOptions,
): void {
  const daemon = createDaemon({ peerUid, ...options });
  const http = (
    handler: RequestListener,
    fd: number,
    requestTimeout: number,
  ) => {
    const server = createHttpServer({
      headersTimeout: 5000,
      requestTimeout,
      connectionsCheckingInterval: 1000,
    });
    server.maxConnections = 256;
    const heard = limitSilent(server);
    server.on("request", (request, response) => {
      heard(request.socket);
      handler(request, response);
    });
    server.listen({ fd });
  };
  http(daemon.page, fds.PageV4, 10_000);
  http(daemon.page, fds.PageV6, 10_000);
  http(daemon.proxy, fds.ProxyV4, 300_000);
  http(daemon.proxy, fds.ProxyV6, 300_000);
  const control = createServer();
  control.maxConnections = 128;
  const heard = limitSilent(control);
  control.on("connection", (socket) => {
    socket.once("data", () => heard(socket));
    daemon.control(socket);
  });
  control.listen({ fd: fds.Control });
}

/** All of launchd's sockets, or none ever again under this address. */
export function claimSockets(
  stateDir: string,
  library?: string,
): Record<(typeof SOCKET_NAMES)[number], number> {
  if (portsLost(stateDir)) throw new Error("ports_lost");
  ffi(); // a Node without it says nothing about the ports
  let fds: (string | number)[][];
  try {
    fds = SOCKET_NAMES.map((name) => [name, launchdSocket(name, library)]);
  } catch (error) {
    markPortsLost(stateDir);
    throw error;
  }
  // Outside the try: failing to write this says nothing about the ports.
  prepareMark(stateDir);
  return Object.fromEntries(fds);
}

/** `daemon serve`: only launchd starts this, as the hidden user. */
export function serve(): void {
  if (process.getuid!() === 0)
    throw new Error("The daemon must not run as root.");
  process.umask(0o077);
  process.env.TMPDIR = join(ROOT, "state/tmp"); // never the per-user folder macOS keeps
  process.on("SIGTERM", () => process.exit(0));
  process.on("uncaughtException", (error) => {
    // The message could hold request data, so log only its type and place.
    console.error(
      new Date().toISOString(),
      error.name,
      error.stack
        ?.split("\n")
        .find((line) => /^\s+at /.test(line))
        ?.trim(),
    );
    process.exit(1);
  });
  const config = readConfig(join(ROOT, "config"));
  serveOn(claimSockets(join(ROOT, "state")), {
    configDir: join(ROOT, "config"),
    stateDir: join(ROOT, "state"),
    clientDir: join(ROOT, "client"),
    bws: join(ROOT, "bin/bws"),
    bwsServer: config.bwsServer,
    workerDeploy: () => readConfig(join(ROOT, "config")).workerDeploy,
    workerDeposit: () => readConfig(join(ROOT, "config")).workerDeposit,
    ownerUid: config.ownerUid,
    pageHost: config.pageHost,
    pagePort: PAGE_PORT,
    proxyPort: PROXY_PORT,
  });
}
