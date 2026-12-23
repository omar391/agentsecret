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
import { createServer, type Socket } from "node:net";
import { join } from "node:path";
import { createDaemon, type DaemonOptions } from "./daemon";
import { readJson } from "./enrolment";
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

export function serveOn(
  fds: Record<(typeof SOCKET_NAMES)[number], number>,
  options: DaemonOptions,
): void {
  const daemon = createDaemon({ peerUid, ...options });
  const http = (handler: RequestListener, fd: number) => {
    const server = createHttpServer(handler);
    server.maxConnections = 256;
    server.listen({ fd });
  };
  http(daemon.page, fds.PageV4);
  http(daemon.page, fds.PageV6);
  http(daemon.proxy, fds.ProxyV4);
  http(daemon.proxy, fds.ProxyV6);
  const control = createServer(daemon.control);
  control.maxConnections = 32;
  control.listen({ fd: fds.Control });
}

/** `daemon serve`: only launchd starts this, as the hidden user. */
export function serve(): void {
  if (process.getuid!() === 0)
    throw new Error("The daemon must not run as root.");
  process.umask(0o077);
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
  const config = readJson(join(ROOT, "config/config.json")) as {
    ownerUid?: unknown;
    bwsServer?: unknown;
  } | null;
  if (!Number.isInteger(config?.ownerUid))
    throw new Error("daemon_config_invalid");
  const fds = Object.fromEntries(
    SOCKET_NAMES.map((name) => [name, launchdSocket(name)]),
  ) as Record<(typeof SOCKET_NAMES)[number], number>;
  serveOn(fds, {
    configDir: join(ROOT, "config"),
    stateDir: join(ROOT, "state"),
    clientDir: join(ROOT, "client"),
    bws: join(ROOT, "bin/bws"),
    bwsServer:
      typeof config!.bwsServer === "string" ? config!.bwsServer : undefined,
    ownerUid: config!.ownerUid as number,
    pagePort: PAGE_PORT,
    proxyPort: PROXY_PORT,
  });
}
