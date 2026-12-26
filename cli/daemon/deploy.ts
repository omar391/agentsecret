/** Only an already bundled ES module. No project configuration, hooks or tools. */
import { createHash, randomBytes } from "node:crypto";
import {
  closeSync,
  constants,
  fstatSync,
  lstatSync,
  openSync,
  opendirSync,
  readSync,
} from "node:fs";
import { isAbsolute, join, normalize } from "node:path";
import { EntryError } from "./entry";
import { uuid, type WorkerDeploy } from "./worker";

/** Trusted daemon dependency. Authenticate an independently reviewed off-host
 * build for this target. Neither the local digest nor caller proof is input. */
export type BuildVerifier = (request: {
  account: string;
  worker: string;
  commit: string;
}) => Promise<{ commit: string; digest: string } | undefined>;

const moduleName = "worker.js";
const limit = 3 * 1024 * 1024;

// The Mac daemon already requires node:ffi. Anchor the read in the opened
// directory even if an ancestor is renamed while listing its contents.
let openAt: ((fd: number, name: string, flags: number) => number) | undefined;
function openModule(directory: number, file: string) {
  const flags = constants.O_NOFOLLOW | constants.O_NONBLOCK;
  if (process.platform === "linux") return openSync(file, flags);
  openAt ??= process
    .getBuiltinModule("node:ffi")
    ?.dlopen("/usr/lib/libSystem.B.dylib", {
      openat: { return: "i32", arguments: ["i32", "string", "i32"] },
    }).functions.openat;
  const fd = openAt?.(directory, moduleName, flags | 0x01000000); // Darwin O_CLOEXEC
  if (fd === undefined || fd < 0) throw new Error("bundle_invalid");
  return fd;
}

function readModule(folder: string, owner: number) {
  const invalid = new Error("bundle_invalid");
  if (
    !isAbsolute(folder) ||
    normalize(folder) !== folder ||
    folder.includes("\0")
  )
    throw invalid;
  // Darwin O_NOFOLLOW_ANY rejects symlinks in every component, including
  // ancestors replaced between checks. Linux tests walk through pinned fds.
  const { O_DIRECTORY, O_NOFOLLOW } = constants;
  let directory: number;
  let path = folder;
  if (process.platform === "darwin") {
    directory = openSync(folder, 0x20000000 | O_DIRECTORY);
  } else if (process.platform === "linux") {
    directory = openSync("/", O_DIRECTORY);
    for (const part of folder.split("/").filter(Boolean)) {
      const previous = directory;
      try {
        directory = openSync(
          "/proc/self/fd/" + previous + "/" + part,
          O_NOFOLLOW | O_DIRECTORY,
        );
      } finally {
        closeSync(previous);
      }
    }
    path = "/proc/self/fd/" + directory + "/";
  } else throw invalid;
  try {
    const root = fstatSync(directory, { bigint: true });
    if (root.uid !== BigInt(owner)) throw invalid;
    const dir = opendirSync(path);
    try {
      if (dir.readSync()?.name !== moduleName || dir.readSync()) throw invalid;
    } finally {
      dir.closeSync();
    }
    const file = join(path, moduleName);
    const before = lstatSync(file, { bigint: true });
    if (
      !before.isFile() ||
      before.uid !== root.uid ||
      before.nlink !== 1n ||
      before.size < 1n ||
      before.size > BigInt(limit)
    )
      throw invalid;
    const fd = openModule(directory, file);
    try {
      const opened = fstatSync(fd, { bigint: true });
      if (
        opened.dev !== before.dev ||
        opened.ino !== before.ino ||
        opened.ctimeNs !== before.ctimeNs
      )
        throw invalid;
      const data = Buffer.alloc(Number(before.size));
      let offset = 0;
      while (offset < data.length) {
        const count = readSync(fd, data, offset, data.length - offset, null);
        if (!count) throw invalid;
        offset += count;
      }
      if (
        fstatSync(fd, { bigint: true }).ctimeNs !== before.ctimeNs ||
        fstatSync(directory, { bigint: true }).ctimeNs !== root.ctimeNs
      )
        throw invalid;
      // Preserve even a BOM and CRLF when the HTTPS transport writes UTF-8.
      return new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(
        data,
      );
    } finally {
      closeSync(fd);
    }
  } finally {
    closeSync(directory);
  }
}

function describe(b: Record<string, string>) {
  const { type, name, ...fields } = b;
  const keys = Object.keys(fields);
  if (type === "secret_text" && !keys.length)
    return name + " (secret_text) -> existing secret " + name;
  if (keys.length !== 1) throw new Error("bindings_refused");
  if (type === "d1" && keys[0] === "id" && uuid(fields.id))
    return name + " (d1) -> " + fields.id;
  if (
    type === "kv_namespace" &&
    keys[0] === "namespace_id" &&
    typeof fields.namespace_id === "string" &&
    /^[0-9a-f]{32}$/.test(fields.namespace_id)
  )
    return name + " (kv_namespace) -> " + fields.namespace_id;
  if (
    type === "r2_bucket" &&
    keys[0] === "bucket_name" &&
    typeof fields.bucket_name === "string" &&
    /^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$/.test(fields.bucket_name)
  )
    return name + " (r2_bucket) -> " + fields.bucket_name;
  throw new Error("bindings_refused");
}

export function bundle(
  target: WorkerDeploy,
  folder: string,
  commit: string,
  owner: number,
  verify?: BuildVerifier,
) {
  const source = readModule(folder, owner);
  const digest = createHash("sha256").update(source).digest("hex");
  const { account, worker, environment } = target;
  return {
    async verifyBuild(hasBindings: boolean) {
      // Only an explicitly isolated test Worker with zero bindings is exempt.
      if (!verify && environment === "isolated-test" && !hasBindings) return;
      let proof;
      try {
        proof = await verify?.({ account, worker, commit });
      } catch {
        throw new EntryError("independent_build_unavailable");
      }
      if (!proof) throw new EntryError("independent_build_unavailable");
      if (proof.commit !== commit || proof.digest !== digest)
        throw new EntryError("independent_build_mismatch");
    },
    plan(canonical: string) {
      const {
        bindings,
        script_runtime,
      }: {
        bindings: Record<string, string>[];
        script_runtime: { compatibility_date: string };
      } = JSON.parse(canonical);
      const compatibility = script_runtime.compatibility_date;
      const details = bindings.map(describe);
      const secrets = bindings
        .filter((b) => b.type === "secret_text")
        .map((b) => b.name);
      const text = [
        "Existing bindings:",
        ...(details.length ? details.map((line) => "  " + line) : ["  None"]),
        "Existing secrets: " + (secrets.join(", ") || "None"),
        "Reviewed commit: " + commit,
        "Bundle SHA-256: " + digest,
        verify
          ? "Independent build matched."
          : "Isolated test only. Commit supplied by caller, no independent build.",
        "Module: " + moduleName + " (compatibility date " + compatibility + ")",
        "Effect: Upload one version and route 100% of live traffic to it.",
        "Static assets are not kept.",
      ];
      if (text.join("\n").length > 48000) throw new Error("bindings_refused");
      return {
        text,
        upload() {
          // No caller-supplied metadata. Preserve secret values at Cloudflare.
          const metadata = JSON.stringify({
            main_module: moduleName,
            compatibility_date: compatibility,
            bindings: bindings.filter((b) => b.type !== "secret_text"),
            ...(secrets.length && { keep_bindings: ["secret_text"] }),
          });
          const boundary = "agentsecret-" + randomBytes(24).toString("hex");
          if (source.includes(boundary) || metadata.includes(boundary))
            throw new Error("boundary_invalid");
          const body = [
            "--" + boundary,
            'Content-Disposition: form-data; name="metadata"',
            "Content-Type: application/json",
            "",
            metadata,
            "--" + boundary,
            'Content-Disposition: form-data; name="worker.js"; filename="worker.js"',
            "Content-Type: application/javascript+module",
            "",
            source,
            "--" + boundary + "--",
            "",
          ].join("\r\n");
          return { body, type: "multipart/form-data; boundary=" + boundary };
        },
      };
    },
  };
}
