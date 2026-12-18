/**
 * Docker Sandboxes-backed run executor. Consumes the supervisor
 * docker-plan/v1 JSON and drives the emitted sbx argv sequence with a
 * scrubbed environment, ordered policy audits, guaranteed sandbox removal
 * and bounded receipts. Credential reference bindings are refused upstream
 * by the supervisor; this module never handles secret values.
 */

import { spawn } from "node:child_process";
import crypto, { createHash, randomBytes } from "node:crypto";
import { StringDecoder } from "node:string_decoder";
import fs, {
  mkdtempSync,
  rmSync,
  existsSync,
  statSync,
  readFileSync,
  chmodSync,
  mkdirSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, join } from "node:path";
import { PolicyAuditError, verifyRuntimePolicyAudit } from "./policy-audit";
import type { RunSpec } from "./run-spec";
import { buildRunRequest } from "./run-spec";

export interface SbxArgvPlan {
  schema: string;
  sandbox_name: string;
  scratch: string;
  host_environment_to_remove: string[];
  global_credential_audit: string[];
  sandbox_credential_audit: string[];
  account_policy_audit: string[];
  create: string[];
  sandbox_policy_audit: string[];
  allow_rules: string[][];
  verify_policy: string[];
  mcp_add?: string[];
  mcp_load?: string[];
  mcp_unload?: string[];
  mcp_remove?: string[];
  execute: string[];
  remove: string[];
  staged_files: { guest_path: string; mode: string; byte_length: number }[];
}

export interface RunStageResult {
  stage: string;
  exitCode: number | null;
  signal: string | null;
  audit?: { credentialsEmpty: true } | { policyVerified: true };
  error?: string;
}

export interface RunReceipt {
  status:
    | "completed"
    | "failed"
    | "cancelled"
    | "runtime_not_qualified"
    | "plan_failed"
    | "policy_refused";
  reason?: string;
  sandboxName?: string;
  exitCode?: number | null;
  signal?: string | null;
  stages: RunStageResult[];
  cleanup: { sandboxRemoved: boolean; scratchRemoved: boolean };
}

export interface RunOptions {
  sbxPath?: string;
  supervisorPath?: string;
  /** Config dir for the qualification receipt; defaults to the AgentSecret config dir. */
  configDir?: string;
  hostRoot: string;
  scratchParent?: string;
  signal?: AbortSignal;
  runArgv?: ArgvRunner;
  stdout?: NodeJS.WritableStream;
  stderr?: NodeJS.WritableStream;
  auditCaptureLimit?: number;
  /**
   * Optional extra checks after the mandatory T-015 policy verification.
   */
  verifyPolicyAudit?: (
    audits: {
      account: string | undefined;
      sandbox: string | undefined;
      verify: string | undefined;
    },
    declared: DeclaredEgress[],
    sandboxName: string,
  ) => void;
  removeScratch?: (scratch: string) => void;
  /**
   * Restart probe for acceptance harnesses. When set, the runner stops the
   * created sandbox after a successful first guest execution, re-runs the
   * exact planned argv (Docker Sandboxes auto-restarts a stopped sandbox for
   * exec), and requires the second execution to exit 0. Both executions use
   * the same policy, mediation, and environment state. Runtime consumers
   * leave this unset.
   */
  restartProbe?: {
    stopArgv: string[];
  };
  mediation?: {
    origin: string;
    bindingFile: string;
    envFile: string;
    tokens: { envName: string; alias: string; token: string }[];
  };
}

export type ArgvRunner = (
  argv: string[],
  options: ArgvRunOptions,
) => Promise<ArgvRunResult>;

export interface ArgvRunOptions {
  env: NodeJS.ProcessEnv;
  signal?: AbortSignal;
  stdin?: string;
  stdout?: NodeJS.WritableStream;
  stderr?: NodeJS.WritableStream;
  captureStdoutLimit?: number;
}

export interface ArgvRunResult {
  exitCode: number | null;
  signal: string | null;
  stdout?: string;
  stderr?: string;
  error?: string;
}

const DEFAULT_AUDIT_CAPTURE_LIMIT = 256 * 1024;
const KILL_GRACE_MS = 5_000;
const OUTPUT_DRAIN_GRACE_MS = 1_000;
const CLEANUP_TIMEOUT_MS = 10_000;
export const SBX_QUALIFIED_VERSION = "v0.53.0";
export const SBX_QUALIFIED_SHA256 =
  "d0c226ef44eaf5327d00adeee5db0a753cbce790a9fd0a8047d96a98479aeba9";
export const T015_EVIDENCE_SHA256 =
  "7a429a4b4455c61eaff9755b6ddc7525f0982128570101a5c7e16bf31d831d4b";

export class RunSpecLikeError extends Error {
  readonly code: string;
  constructor(code: string) {
    super(code);
    this.code = code;
  }
}

// T-015 managed Git acceptance, aarch64-apple-darwin bundle f6ec9ee3…
// This is the SHA-256 of the entrypoint, not of the bundle manifest.
const TRUST_DIR = "/Library/AgentSecret";
const SUPERVISOR = TRUST_DIR + "/agentsecret-supervisor";
const SUPERVISOR_SHA256 =
  "7862f83816266210296a21a2adf0dcabb202afe256606d368cad5284b2a5927b";

// Check every component before use. A digest alone would leave a writable
// path replaceable between hashing, docker-plan and subsequent MCP launches.
function protectedFile(path: string): boolean {
  for (const component of ["/", "/Library", TRUST_DIR, path]) {
    const stat = fs.lstatSync(component);
    if (
      stat.uid !== 0 ||
      (stat.mode & 0o022) !== 0 ||
      !(component === path ? stat.isFile() : stat.isDirectory())
    )
      return false;
    try {
      fs.accessSync(component, fs.constants.W_OK);
      return false;
    } catch (error) {
      const code = (error as NodeJS.ErrnoException).code;
      if (code !== "EACCES" && code !== "EROFS") return false;
    }
  }
  return true;
}

function supervisorVerified(explicit?: string): boolean {
  try {
    return (
      process.env.AGENTSECRET_SUPERVISOR === undefined &&
      (explicit === undefined || explicit === SUPERVISOR) &&
      protectedFile(SUPERVISOR) &&
      isExecutable(SUPERVISOR) &&
      crypto.hash("sha256", fs.readFileSync(SUPERVISOR)) === SUPERVISOR_SHA256
    );
  } catch {
    return false;
  }
}

export function sbxCandidates(env: NodeJS.ProcessEnv = process.env): string[] {
  const candidates: string[] = [];
  if (env.AGENTSECRET_SBX) candidates.push(env.AGENTSECRET_SBX);
  candidates.push("sbx");
  return candidates;
}

function executableFile(path: string): boolean {
  try {
    return statSync(path).isFile();
  } catch {
    return false;
  }
}

export function resolveBinary(
  candidates: string[],
  explicit?: string,
): string | undefined {
  if (explicit) {
    if (explicit.includes("/"))
      return executableFile(explicit) ? explicit : undefined;
    return explicit;
  }
  for (const candidate of candidates) {
    if (candidate.includes("/")) {
      if (executableFile(candidate)) return candidate;
    } else {
      return candidate;
    }
  }
  return undefined;
}

export function generateSandboxName(): string {
  return "agentsecret-run-" + randomBytes(8).toString("hex");
}

export async function buildRunPlan(
  spec: RunSpec,
  options: RunOptions,
): Promise<{
  plan: SbxArgvPlan;
  requestJson: string;
  scratchParent: string;
  cleanupScratch(): void;
}> {
  if (!supervisorVerified(options.supervisorPath))
    throw new RunSpecLikeError("supervisor_integrity_unverified");
  const sbx = resolveBinary(sbxCandidates(), options.sbxPath);
  if (!sbx) throw new RunSpecLikeError("sbx_unavailable");

  const bindings = options.mediation?.tokens.map((binding) => ({
    envName: binding.envName,
    placeholder: binding.token,
  }));
  const requestJson = JSON.stringify(
    buildRunRequest(
      spec,
      bindings,
      options.mediation
        ? {
            mediatorOrigin: options.mediation.origin,
            bindingFile: options.mediation.bindingFile,
            envFile: options.mediation.envFile,
          }
        : undefined,
    ),
  );
  const scratchParent = mkdtempSync(
    join(options.scratchParent || tmpdir(), "agentsecret-run-"),
  );
  const scratch = join(scratchParent, "workspace");
  const sandboxName = generateSandboxName();

  const runArgv = options.runArgv ?? defaultArgvRunner;
  const result = await runArgv(
    [
      SUPERVISOR,
      "docker-plan",
      "--host-root",
      options.hostRoot,
      "--scratch",
      scratch,
      "--sandbox-name",
      sandboxName,
    ],
    { env: {}, stdin: requestJson },
  );

  const cleanupScratch = () => {
    try {
      rmSync(scratchParent, { recursive: true, force: true });
    } catch {
      /* best effort */
    }
  };

  if (result.error || result.exitCode !== 0) {
    cleanupScratch();
    throw new RunSpecLikeError("plan_failed");
  }

  let plan: SbxArgvPlan;
  try {
    plan = JSON.parse(result.stdout || "") as SbxArgvPlan;
  } catch {
    cleanupScratch();
    throw new RunSpecLikeError("plan_invalid_json");
  }
  if (
    plan.schema !== "agentsecret-supervisor/docker-plan/v1" ||
    !Array.isArray(plan.create) ||
    !Array.isArray(plan.execute) ||
    !Array.isArray(plan.remove) ||
    !Array.isArray(plan.allow_rules) ||
    ![plan.mcp_add, plan.mcp_load, plan.mcp_unload, plan.mcp_remove].every(
      (argv) => argv === undefined || Array.isArray(argv),
    )
  ) {
    cleanupScratch();
    throw new RunSpecLikeError("plan_schema_invalid");
  }
  return { plan, requestJson, scratchParent, cleanupScratch };
}

function scrubEnv(env: NodeJS.ProcessEnv, remove: string[]): NodeJS.ProcessEnv {
  const out: NodeJS.ProcessEnv = { ...env };
  for (const key of remove) delete out[key];
  return out;
}

export const defaultArgvRunner: ArgvRunner = (argv, options) =>
  new Promise((resolve) => {
    const [command, ...args] = argv;
    const child = spawn(command, args, {
      env: options.env,
      stdio: ["pipe", "pipe", "pipe"],
      detached: true,
    });
    let stdout = "";
    let truncated = false;
    let stderr = "";
    const stdoutDecoder = new StringDecoder("utf8");
    const stderrDecoder = new StringDecoder("utf8");
    let outputError: string | undefined;
    let killTimer: NodeJS.Timeout | undefined;
    let outputDrainTimer: NodeJS.Timeout | undefined;
    const outputStreams = new Set<NodeJS.WritableStream>();
    let pendingWrites = 0;
    let childResult: ArgvRunResult | undefined;
    let childClosed = false;
    let cancellationRequested = false;
    let outputDrainTimedOut = false;
    let outputListenersRemoved = false;
    let outputListenerCleanupScheduled = false;
    const captureLimit =
      options.captureStdoutLimit ?? DEFAULT_AUDIT_CAPTURE_LIMIT;
    let settled = false;
    const removeOutputListenersWhenDrained = () => {
      if (
        !settled ||
        pendingWrites > 0 ||
        outputListenersRemoved ||
        outputListenerCleanupScheduled
      )
        return;
      outputListenerCleanupScheduled = true;
      setImmediate(() => {
        outputListenerCleanupScheduled = false;
        if (!settled || pendingWrites > 0 || outputListenersRemoved) return;
        outputListenersRemoved = true;
        for (const stream of outputStreams)
          stream.removeListener("error", onOutputError);
      });
    };
    const finishWhenDrained = () => {
      if (!childClosed || settled) return;
      if (pendingWrites > 0 && !outputDrainTimedOut) {
        if (!outputDrainTimer) {
          outputDrainTimer = setTimeout(() => {
            outputDrainTimer = undefined;
            outputDrainTimedOut = true;
            outputError ||= "output_drain_timeout";
            finishWhenDrained();
          }, OUTPUT_DRAIN_GRACE_MS);
        }
        return;
      }
      setImmediate(() => {
        if (
          !childClosed ||
          (pendingWrites > 0 && !outputDrainTimedOut) ||
          settled ||
          !childResult
        ) {
          finishWhenDrained();
          return;
        }
        settled = true;
        if (killTimer) clearTimeout(killTimer);
        if (outputDrainTimer) clearTimeout(outputDrainTimer);
        outputDrainTimer = undefined;
        if (pendingWrites === 0 || outputDrainTimedOut) {
          outputListenersRemoved = true;
          for (const stream of outputStreams)
            stream.removeListener("error", onOutputError);
        }
        cleanup();
        resolve(
          outputError ? { ...childResult, error: outputError } : childResult,
        );
      });
    };
    const finish = (result: ArgvRunResult) => {
      if (childClosed) return;
      childResult = result;
      childClosed = true;
      if (killTimer) clearTimeout(killTimer);
      killTimer = undefined;
      finishWhenDrained();
    };
    const killGroup = (signal: NodeJS.Signals) => {
      try {
        if (child.pid) process.kill(-child.pid, signal);
      } catch {
        try {
          child.kill(signal);
        } catch {
          /* already gone */
        }
      }
    };
    const terminateChild = () => {
      if (childClosed) return;
      killGroup("SIGTERM");
      if (killTimer) return;
      killTimer = setTimeout(() => {
        killTimer = undefined;
        if (!childClosed) killGroup("SIGKILL");
      }, KILL_GRACE_MS);
      killTimer.unref();
    };
    const onOutputError = (error: Error) => {
      if (outputError) return;
      outputError = error.message || "output_stream_error";
      if (childClosed) {
        finishWhenDrained();
        return;
      }
      terminateChild();
    };
    const onAbort = () => {
      cancellationRequested = true;
      terminateChild();
      finishWhenDrained();
    };
    const cleanup = () => {
      options.signal?.removeEventListener("abort", onAbort);
    };
    for (const stream of [options.stdout, options.stderr]) {
      if (!stream || outputStreams.has(stream)) continue;
      outputStreams.add(stream);
      stream.on("error", onOutputError);
    }
    const writeOutput = (
      readable: NodeJS.ReadableStream,
      stream: NodeJS.WritableStream,
      chunk: Buffer,
    ) => {
      pendingWrites += 1;
      let writeFinished = false;
      const completeWrite = (error?: Error | null) => {
        if (writeFinished) return;
        writeFinished = true;
        if (error) onOutputError(error);
        pendingWrites -= 1;
        if (settled) removeOutputListenersWhenDrained();
        else finishWhenDrained();
      };
      try {
        const canContinue = stream.write(chunk, completeWrite);
        if (!canContinue) {
          readable.pause();
          stream.once("drain", () => readable.resume());
        }
      } catch (error) {
        completeWrite(
          error instanceof Error ? error : new Error(String(error)),
        );
      }
    };
    child.stdout?.on("data", (chunk: Buffer) => {
      if (outputError) return;
      if (options.stdout) {
        writeOutput(child.stdout!, options.stdout, chunk);
      } else {
        const decoded = stdoutDecoder.write(chunk);
        if (stdout.length + decoded.length > captureLimit) truncated = true;
        if (!truncated) stdout += decoded;
      }
    });
    child.stderr?.on("data", (chunk: Buffer) => {
      if (outputError) return;
      if (options.stderr) {
        writeOutput(child.stderr!, options.stderr, chunk);
      } else {
        const decoded = stderrDecoder.write(chunk);
        if (stderr.length < captureLimit)
          stderr += decoded.slice(0, captureLimit - stderr.length);
      }
    });
    child.stdin?.on("error", onOutputError);
    if (options.stdin !== undefined) {
      try {
        child.stdin?.write(options.stdin);
      } catch (error) {
        onOutputError(
          error instanceof Error ? error : new Error(String(error)),
        );
      }
    }
    child.stdin?.end();
    options.signal?.addEventListener("abort", onAbort, { once: true });
    if (options.signal?.aborted) onAbort();

    child.on("error", (error) =>
      finish({ exitCode: null, signal: null, error: error.message }),
    );
    child.on("close", (code, signal) => {
      if (!options.stdout) {
        const tail = stdoutDecoder.end();
        if (stdout.length + tail.length > captureLimit) truncated = true;
        if (!truncated) stdout += tail;
      }
      if (!options.stderr && stderr.length < captureLimit)
        stderr += stderrDecoder.end().slice(0, captureLimit - stderr.length);
      finish({
        exitCode: code,
        signal,
        stdout: options.stdout || truncated ? undefined : stdout,
        stderr: options.stderr ? undefined : stderr,
      });
    });
  });

export function isCredentialEmpty(value: unknown): boolean {
  if (value === null || value === undefined) return true;
  if (Array.isArray(value)) return value.every(isCredentialEmpty);
  if (typeof value === "object") {
    return Object.values(value as Record<string, unknown>).every(
      isCredentialEmpty,
    );
  }
  if (typeof value === "string") return value.length === 0;
  if (typeof value === "number") return value === 0;
  if (typeof value === "boolean") return !value;
  return false;
}

export function parseAuditJson(stdout: string | undefined): unknown {
  if (!stdout) throw new RunSpecLikeError("audit_empty_output");
  try {
    const parsed: unknown = JSON.parse(stdout);
    // No audit token in the accepted vocabulary contains whitespace.
    // Reject duplicate keys (JSON.parse would silently keep the last),
    // alternate encodings and any bytes outside the verified document.
    if (JSON.stringify(parsed) !== stdout.replace(/[ \t\r\n]/gu, ""))
      throw new Error();
    return parsed;
  } catch {
    throw new RunSpecLikeError("audit_invalid_json");
  }
}

export function verifySecretAudit(
  stdout: string | undefined,
  stage: string,
): void {
  const parsed = parseAuditJson(stdout);
  // Empty values under arbitrary keys can themselves carry credentials.
  const empty =
    typeof parsed === "object" &&
    parsed !== null &&
    !Array.isArray(parsed) &&
    Object.keys(parsed).length === 4 &&
    Object.entries(parsed).every(([key, value]) =>
      key === "env_only_count"
        ? value === 0
        : ["secrets", "custom_secrets", "shadowed_services"].includes(key) &&
          Array.isArray(value) &&
          value.length === 0,
    );
  if (!empty)
    throw new RunSpecLikeError("unapproved_credential_mapping:" + stage);
}

interface DeclaredEgress {
  host: string;
  method: string;
  path: string;
}

function declaredEgress(plan: SbxArgvPlan): DeclaredEgress[] {
  const out: DeclaredEgress[] = [];
  for (const argv of plan.allow_rules) {
    // Supervisor emits: policy allow network --sandbox <name> <host>
    //   --method <METHOD> --path <path>
    const sandboxFlag = argv.indexOf("--sandbox");
    if (sandboxFlag < 0) continue;
    const host = argv[sandboxFlag + 2];
    const methodIndex = argv.indexOf("--method");
    const pathIndex = argv.indexOf("--path");
    if (host && methodIndex > 0 && pathIndex > 0) {
      out.push({
        host,
        method: argv[methodIndex + 1],
        path: argv[pathIndex + 1],
      });
    }
  }
  return out;
}

// The semantic verifier permits opaque vendor metadata (including arbitrary
// names, reasons and provenance). No free-form fields are qualified here.
function checkPolicyVocabulary(
  stdout: string | undefined,
  declared: DeclaredEgress[],
  sandboxName: string,
): void {
  const allowed = new Set([
    "global",
    "sandbox:" + sandboxName,
    sandboxName,
    "network",
    "http",
    "allow",
    "deny",
    "active",
    "inactive",
    "**",
    "net:connect:tcp",
    "net:connect:udp",
    ...declared.flatMap(({ host, method, path }) => [host, method, path]),
  ]);
  const fields = new Set([
    "rules",
    "scope",
    "sandbox_id",
    "resource_type",
    "decision",
    "status",
    "resources",
    "actions",
    "methods",
    "http_targets",
    "host",
    "path",
  ]);
  const valid = (value: unknown): boolean => {
    if (typeof value === "string") return allowed.has(value);
    if (Array.isArray(value)) return value.every(valid);
    return (
      typeof value === "object" &&
      value !== null &&
      Object.entries(value).every(
        ([key, item]) => fields.has(key) && valid(item),
      )
    );
  };
  if (!valid(parseAuditJson(stdout)))
    throw new PolicyAuditError("policy_audit_unexpected_field");
}

export async function executeSbxPlan(
  plan: SbxArgvPlan,
  sbxPath: string,
  options: RunOptions,
  expectedSbxSha256?: string,
): Promise<RunReceipt> {
  const runArgv = options.runArgv ?? defaultArgvRunner;
  const env = scrubEnv(process.env, plan.host_environment_to_remove || []);
  const stages: RunStageResult[] = [];
  const receipt: RunReceipt = {
    status: "failed",
    sandboxName: plan.sandbox_name,
    stages,
    cleanup: { sandboxRemoved: false, scratchRemoved: false },
  };
  const egress = declaredEgress(plan);
  const auditLimit = options.auditCaptureLimit ?? DEFAULT_AUDIT_CAPTURE_LIMIT;

  const run = async (
    stage: string,
    argv: string[],
    opts: {
      audit?: boolean;
      stdin?: string;
      stream?: boolean;
      signal?: AbortSignal;
    } = {},
  ) => {
    if (
      expectedSbxSha256 !== undefined &&
      !sbxDigestMatches(sbxPath, expectedSbxSha256)
    ) {
      const error = "runtime_integrity_lost";
      stages.push({ stage, exitCode: null, signal: null, error });
      throw new RunSpecLikeError(stage + ":" + error);
    }
    const fullArgv = [sbxPath, ...argv];
    const result = await runArgv(fullArgv, {
      env,
      signal: opts.signal ?? options.signal,
      stdin: opts.stdin,
      stdout: opts.stream ? options.stdout : undefined,
      stderr: opts.stream ? options.stderr : undefined,
      captureStdoutLimit: auditLimit,
    });
    const record: RunStageResult = {
      stage,
      exitCode: result.exitCode,
      signal: opts.audit ? null : result.signal,
    };
    if (result.error)
      record.error =
        opts.stream && result.error === "output_drain_timeout"
          ? "output_drain_timeout"
          : opts.stream
            ? "output_stream_error"
            : "stage_failed";
    stages.push(record);
    if (
      opts.audit &&
      (result.signal ||
        result.stderr ||
        result.error ||
        (result.stdout?.length ?? 0) > auditLimit)
    )
      throw new RunSpecLikeError("audit_failed");
    return { ...result, error: record.error, record };
  };

  const requireOk = (stage: string, result: ArgvRunResult) => {
    if (result.error)
      throw new RunSpecLikeError(stage + ":spawn:" + result.error);
    if (result.exitCode !== 0)
      throw new RunSpecLikeError(
        stage + ":exit:" + (result.exitCode ?? "signal"),
      );
  };

  const policyAudit = async (stage: string, argv: string[]) => {
    const result = await run(stage, argv, { audit: true });
    requireOk(stage, result);
    checkPolicyVocabulary(result.stdout, egress, plan.sandbox_name);
    return result;
  };

  let sandboxCreated = false;
  try {
    for (const scope of ["global", "sandbox"] as const) {
      const stage = `${scope}_credential_audit` as const;
      const result = await run(stage, plan[stage], { audit: true });
      requireOk(stage, result);
      verifySecretAudit(result.stdout, scope);
      result.record.audit = { credentialsEmpty: true };
    }

    const accountAudit = await policyAudit(
      "account_policy_audit",
      plan.account_policy_audit,
    );

    const create = await run("create", plan.create);
    requireOk("create", create);
    sandboxCreated = true;

    const sandboxPolicy = await policyAudit(
      "sandbox_policy_audit",
      plan.sandbox_policy_audit,
    );

    for (const [index, argv] of plan.allow_rules.entries()) {
      const grant = await run("allow_rule_" + index, argv);
      requireOk("allow_rule_" + index, grant);
    }

    const verify = await policyAudit("verify_policy", plan.verify_policy);
    const audits = {
      account: accountAudit.stdout,
      sandbox: sandboxPolicy.stdout,
      verify: verify.stdout,
    };
    verifyRuntimePolicyAudit(audits, egress, plan.sandbox_name);
    options.verifyPolicyAudit?.(audits, egress, plan.sandbox_name);
    for (const result of [accountAudit, sandboxPolicy, verify])
      result.record.audit = { policyVerified: true };

    if (
      plan.create.length > 0 &&
      (plan.mcp_load?.length ?? 0) > 0 &&
      plan.mcp_add !== undefined &&
      plan.mcp_load !== undefined
    ) {
      const add = await run("mcp_add", plan.mcp_add);
      requireOk("mcp_add", add);
      const load = await run("mcp_load", plan.mcp_load);
      requireOk("mcp_load", load);
    }

    const execute = await run("execute", plan.execute, { stream: true });
    receipt.exitCode = execute.exitCode;
    receipt.signal = execute.signal;
    if (execute.error)
      throw new RunSpecLikeError("execute:spawn:" + execute.error);
    receipt.status = execute.exitCode === 0 ? "completed" : "failed";
    if (execute.exitCode !== 0 && !execute.signal)
      receipt.reason = "guest_exit:" + execute.exitCode;
    if (execute.signal) {
      receipt.status = "cancelled";
      receipt.reason = "guest_signal:" + execute.signal;
    }
    if (receipt.status === "completed" && options.restartProbe) {
      const stop = await run("restart_stop", options.restartProbe.stopArgv);
      requireOk("restart_stop", stop);
      const restart = await run("restart_execute", plan.execute, {
        stream: true,
      });
      receipt.exitCode = restart.exitCode;
      receipt.signal = restart.signal;
      if (restart.error)
        throw new RunSpecLikeError("restart_execute:spawn:" + restart.error);
      if (restart.exitCode !== 0 || restart.signal) {
        receipt.status = "failed";
        receipt.reason = restart.signal
          ? "restart_guest_signal:" + restart.signal
          : "restart_guest_exit:" + restart.exitCode;
      }
    }
  } catch (error) {
    if (error instanceof PolicyAuditError) {
      receipt.status = "policy_refused";
      // PolicyAuditError may suffix its code with an untrusted rule key.
      receipt.reason = error.code.split(":", 1)[0];
    } else if (error instanceof RunSpecLikeError) {
      receipt.status =
        error.code.startsWith("unapproved_") ||
        error.code.startsWith("audit_") ||
        error.code.startsWith("policy_")
          ? "policy_refused"
          : "failed";
      receipt.reason = error.code;
    } else if (options.signal?.aborted) {
      receipt.status = "cancelled";
      receipt.reason = "aborted";
    } else {
      receipt.status = "failed";
      receipt.reason = "internal_error";
    }
  } finally {
    if (
      (plan.mcp_unload?.length ?? 0) > 0 &&
      sandboxCreated &&
      plan.mcp_unload
    ) {
      try {
        await run("mcp_unload", plan.mcp_unload, {
          signal: AbortSignal.timeout(CLEANUP_TIMEOUT_MS),
        });
      } catch {
        // Registration removal below still runs; sandbox removal follows.
      }
    }
    if ((plan.mcp_remove?.length ?? 0) > 0 && plan.mcp_remove) {
      try {
        await run("mcp_remove", plan.mcp_remove, {
          signal: AbortSignal.timeout(CLEANUP_TIMEOUT_MS),
        });
      } catch {
        // Registration removal was attempted; sandbox removal still runs.
      }
    }
    if (sandboxCreated || plan.remove.length > 0) {
      try {
        const remove = await run("remove", plan.remove, {
          signal: AbortSignal.timeout(CLEANUP_TIMEOUT_MS),
        });
        receipt.cleanup.sandboxRemoved = remove.exitCode === 0 && !remove.error;
      } catch {
        receipt.cleanup.sandboxRemoved = false;
      }
    } else {
      receipt.cleanup.sandboxRemoved = true;
    }
    try {
      const removeScratch =
        options.removeScratch ??
        ((scratch: string) =>
          rmSync(scratch, { recursive: true, force: true }));
      removeScratch(plan.scratch);
      receipt.cleanup.scratchRemoved = !existsSync(plan.scratch);
    } catch {
      receipt.cleanup.scratchRemoved = false;
    }
    if (
      receipt.status === "completed" &&
      (!receipt.cleanup.sandboxRemoved || !receipt.cleanup.scratchRemoved)
    ) {
      receipt.status = "failed";
      receipt.reason = "cleanup_failed";
    }
  }
  return receipt;
}

export async function runGuestCommand(
  spec: RunSpec,
  options: RunOptions,
): Promise<RunReceipt> {
  const sbx = resolvePinnedSbx(options.sbxPath);
  const qualified =
    runtimeQualified(options.configDir) && !!sbx && pinnedSbxDigestMatches(sbx);
  if (!qualified || !sbx) {
    return {
      status: "runtime_not_qualified",
      reason: "runtime_not_qualified",
      stages: [],
      cleanup: { sandboxRemoved: true, scratchRemoved: true },
    };
  }
  let pinnedSbx: PinnedSbxRuntime;
  try {
    pinnedSbx = pinSbxRuntime(sbx);
  } catch {
    return {
      status: "runtime_not_qualified",
      reason: "runtime_not_qualified",
      stages: [],
      cleanup: { sandboxRemoved: true, scratchRemoved: true },
    };
  }
  let built: Awaited<ReturnType<typeof buildRunPlan>>;
  try {
    built = await buildRunPlan(spec, { ...options, sbxPath: pinnedSbx.path });
  } catch (error) {
    pinnedSbx.cleanup();
    return {
      status: "plan_failed",
      reason:
        error instanceof Error ? error.message.slice(0, 160) : "plan_failed",
      stages: [],
      cleanup: { sandboxRemoved: true, scratchRemoved: true },
    };
  }
  try {
    return await executeSbxPlan(
      built.plan,
      pinnedSbx.path,
      options,
      pinnedSbx.sha256,
    );
  } finally {
    built.cleanupScratch();
    pinnedSbx.cleanup();
  }
}

function resolvePinnedSbx(explicit?: string): string | undefined {
  const selected = explicit ?? process.env.AGENTSECRET_SBX ?? "sbx";
  if (selected.includes("/"))
    return executableFile(selected) && isExecutable(selected)
      ? selected
      : undefined;
  for (const directory of (process.env.PATH ?? "").split(delimiter)) {
    if (!directory) continue;
    const candidate = join(directory, selected);
    try {
      if (executableFile(candidate) && isExecutable(candidate))
        return candidate;
    } catch {
      // Continue through PATH; an unresolved command is not qualified.
    }
  }
  return undefined;
}

function isExecutable(path: string): boolean {
  try {
    fs.accessSync(path, fs.constants.X_OK);
    return true;
  } catch {
    return false;
  }
}

function pinnedSbxDigestMatches(sbxPath: string): boolean {
  return sbxDigestMatches(sbxPath, SBX_QUALIFIED_SHA256);
}

function sbxDigestMatches(sbxPath: string, expectedSha256: string): boolean {
  try {
    return (
      createHash("sha256").update(readFileSync(sbxPath)).digest("hex") ===
      expectedSha256
    );
  } catch {
    return false;
  }
}

interface PinnedSbxRuntime {
  path: string;
  sha256: string;
  cleanup(): void;
}

/** Copy verified bytes into a private directory before any asynchronous work. */
export function pinSbxRuntime(
  sbxPath: string,
  expectedSha256 = SBX_QUALIFIED_SHA256,
): PinnedSbxRuntime {
  const bytes = readFileSync(sbxPath);
  const sourceDigest = createHash("sha256").update(bytes).digest("hex");
  if (sourceDigest !== expectedSha256)
    throw new RunSpecLikeError("runtime_integrity_unverified");

  const directory = mkdtempSync(join(tmpdir(), "agentsecret-sbx-runtime-"));
  try {
    const path = join(directory, "sbx");
    writeFileSync(path, bytes, { mode: 0o500, flag: "wx" });
    chmodSync(path, 0o500);
    const copiedDigest = createHash("sha256")
      .update(readFileSync(path))
      .digest("hex");
    if (copiedDigest !== expectedSha256)
      throw new RunSpecLikeError("runtime_integrity_unverified");
    return {
      path,
      sha256: expectedSha256,
      cleanup: () => rmSync(directory, { recursive: true, force: true }),
    };
  } catch (error) {
    rmSync(directory, { recursive: true, force: true });
    throw error;
  }
}

// The installer owns the receipt and the actual T-015 evidence. Re-derive
// every byte from pinned inputs, the current uid and the canonical config
// directory. The local entry only links to this installation. Never read
// through it or accept a caller-written copy, even a byte-identical one.
const SYSTEM_RECEIPT = TRUST_DIR + "/runtime-qualified.json";
const EVIDENCE = TRUST_DIR + "/t015-microvm-qualification.md";

function authorizedReceipt(configDir: string): boolean {
  if (
    !supervisorVerified() ||
    !protectedFile(SYSTEM_RECEIPT) ||
    !protectedFile(EVIDENCE) ||
    crypto.hash("sha256", fs.readFileSync(EVIDENCE)) !== T015_EVIDENCE_SHA256
  )
    return false;
  const expected = Buffer.from(
    JSON.stringify({
      schema: "agentsecret.runtime-qualified/v2",
      uid: process.getuid!(),
      config_sha256: crypto.hash("sha256", fs.realpathSync(configDir)),
      supervisor_sha256: SUPERVISOR_SHA256,
      sbx_version: SBX_QUALIFIED_VERSION,
      sbx_sha256: SBX_QUALIFIED_SHA256,
      evidence_sha256: T015_EVIDENCE_SHA256,
    }) + "\n",
  );
  return fs.readFileSync(SYSTEM_RECEIPT).equals(expected);
}

export function runtimeQualified(configDir?: string): boolean {
  if (!configDir) return false;
  try {
    return (
      fs.readlinkSync(join(configDir, "runtime-qualified.json")) ===
        SYSTEM_RECEIPT && authorizedReceipt(configDir)
    );
  } catch {
    return false;
  }
}

export function writeRuntimeQualificationReceipt(configDir: string): void {
  try {
    mkdirSync(configDir, { recursive: true, mode: 0o700 });
    if (!authorizedReceipt(configDir))
      throw new RunSpecLikeError("runtime_not_qualified");
    // Replace the directory entry without following a caller-provided link.
    const temp = mkdtempSync(join(configDir, ".qualification-"));
    try {
      const file = join(temp, "receipt");
      fs.symlinkSync(SYSTEM_RECEIPT, file);
      fs.renameSync(file, join(configDir, "runtime-qualified.json"));
    } finally {
      rmSync(temp, { recursive: true, force: true });
    }
  } catch {
    throw new RunSpecLikeError("runtime_not_qualified");
  }
}
