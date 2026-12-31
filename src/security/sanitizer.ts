import { Buffer } from "node:buffer";

/** Parse a response and refuse it if any form of the injected secret appears anywhere in it. */
function inspectResponse(raw: string, headers: Headers, targets: string[]) {
  let payload: unknown;
  let originalJson: string | undefined;
  try {
    payload = JSON.parse(raw);
    originalJson = raw;
  } catch {
    payload = raw;
  }
  if (
    scrubSecretsFromPayload([...headers], targets, false).redactionsCount ||
    scrubSecretsFromPayload(payload, targets, false, originalJson)
      .redactionsCount
  )
    throw new Error("unsafe_upstream_response");
  return payload;
}

/**
 * Inspect the full upstream response before projecting any fields. Never return
 * scrubbed material, headers, or a whole subtree authorized by a parent key.
 */
export function allowResponseFields(
  raw: string,
  headers: Headers,
  targets: string[],
  fields: string[] | "status_only" = "status_only",
): Record<string, unknown> | null {
  const payload = inspectResponse(raw, headers, targets);
  if (fields === "status_only") return null;
  if (!payload || typeof payload !== "object" || Array.isArray(payload))
    throw new Error("invalid_response_object");

  const result: Record<string, unknown> = Object.create(null);
  for (const field of fields) {
    if (!Object.hasOwn(payload, field)) continue;
    const value = (payload as Record<string, unknown>)[field];
    if (value !== null && typeof value === "object") continue;
    result[field] = value;
  }
  // Keep the credential-pattern and entropy guards for newly issued values,
  // and check the exact JSON that will cross the boundary after projection.
  if (
    scrubSecretsFromPayload(result, targets, true, JSON.stringify(result))
      .redactionsCount
  )
    throw new Error("unsafe_upstream_response");
  return result;
}

/** Names that may hold a credential, whatever its value looks like. */
export const CREDENTIAL_NAME =
  /token|password|secret|credential|session|api[_-]?key|private[_-]?key|authorization|cookie/i;

/**
 * Owner opt-in (`response_fields: "full_json"`): the whole JSON reply, nested values included.
 *
 * A reply holding any form of the injected secret, or a well-known credential pattern, is refused
 * as a whole. What only looks like another credential (text under a credential-like name, or a
 * long high-entropy word) is withheld in place and counted, so one opaque id does not cost the
 * caller the rest of the reply. Numbers under such names (for example token prices) pass.
 */
export function fullJsonResponse(
  raw: string,
  headers: Headers,
  targets: string[],
): { data: unknown; redactionsCount: number } {
  const payload = inspectResponse(raw, headers, targets);
  if (!payload || typeof payload !== "object")
    throw new Error("invalid_response_object");
  if (hasKnownCredential(raw) || hasKnownCredential(JSON.stringify(payload)))
    throw new Error("unsafe_upstream_response");
  let withheld = 0;
  const withhold = (node: unknown, named: boolean): unknown => {
    if (typeof node === "string" && named && node) {
      withheld++;
      return "[REDACTED:CREDENTIAL_FIELD]";
    }
    if (Array.isArray(node)) return node.map((item) => withhold(item, named));
    if (node === null || typeof node !== "object") return node;
    const copy: Record<string, unknown> = Object.create(null);
    for (const [key, value] of Object.entries(node))
      copy[key] = withhold(value, named || CREDENTIAL_NAME.test(key));
    return copy;
  };
  const scanned = scrubSecretsFromPayload(withhold(payload, false), targets);
  // Check the exact text that will cross the boundary.
  const text = JSON.stringify(scanned.sanitized);
  if (scrubSecretsFromPayload(text, targets, false).redactionsCount)
    throw new Error("unsafe_upstream_response");
  return {
    data: scanned.sanitized,
    redactionsCount: withheld + scanned.redactionsCount,
  };
}

function hasKnownCredential(text: string): boolean {
  return KNOWN_CREDENTIAL_PATTERNS.some(({ regex }) => text.search(regex) >= 0);
}

// Well-known credential pattern regular expressions
const KNOWN_CREDENTIAL_PATTERNS: Array<{ name: string; regex: RegExp }> = [
  { name: "GITHUB_TOKEN", regex: /gh[pousr]_[A-Za-z0-9_]{36,255}/g },
  {
    name: "STRIPE_KEY",
    regex: /(?:sk|rk|whsec)_(?:live|test)_[0-9a-zA-Z]{24,}/g,
  },
  {
    name: "SLACK_TOKEN",
    regex: /xox[baprs]-[0-9]{10,13}-[0-9]{10,13}[a-zA-Z0-9-]*/g,
  },
  {
    name: "AWS_ACCESS_KEY",
    regex:
      /(?:A3T[A-Z0-9]|AKIA|AGPA|AIDA|AROA|AIPA|ANPA|ANVA|ASIA)[A-Z0-9]{16}/g,
  },
  { name: "ANTHROPIC_KEY", regex: /sk-ant-[a-zA-Z0-9_\-]{40,}/g },
  { name: "OPENAI_KEY", regex: /sk-[a-zA-Z0-9]{48,}/g },
  {
    name: "JWT_BEARER",
    regex: /eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/g,
  },
];

/**
 * Calculates Shannon entropy for a string (in bits per symbol).
 * Typical English text / JSON keys have entropy 2.5 - 3.5.
 * High-entropy random secrets / hashes typically have entropy > 4.2.
 */
export function calculateShannonEntropy(str: string): number {
  if (!str || str.length === 0) return 0;
  const frequencies: Record<string, number> = {};
  for (let i = 0; i < str.length; i++) {
    const char = str[i];
    frequencies[char] = (frequencies[char] || 0) + 1;
  }

  let entropy = 0;
  const len = str.length;
  for (const count of Object.values(frequencies)) {
    const p = count / len;
    entropy -= p * Math.log2(p);
  }
  return entropy;
}

function generateSecretVariations(secret: string): string[] {
  const variations = new Set<string>();
  function addBase64(bytes: Buffer) {
    const full = bytes.toString("base64");
    variations.add(full);
    variations.add(full.replace(/=+$/, ""));
    variations.add(bytes.toString("base64url"));
    variations.add(full.replace(/\+/g, "-").replace(/\//g, "_"));
    // A surrounding blob can change the two boundary sextets. Keep only
    // sextets made entirely of secret bits at each possible byte offset.
    for (let pad = 0; pad < 3; pad++) {
      const padded = Buffer.concat([Buffer.alloc(pad), bytes]);
      const start = Math.ceil((pad * 8) / 6);
      const end = Math.floor((padded.length * 8) / 6);
      if (end <= start) continue;
      for (const encoding of ["base64", "base64url"] as const)
        variations.add(padded.toString(encoding).slice(start, end));
    }
  }
  for (const value of new Set([secret, secret.trim()])) {
    if (!value) continue;
    variations.add(value);
    variations.add(Array.from(value).reverse().join(""));
    variations.add(JSON.stringify(value).slice(1, -1));
    const form = new URLSearchParams({ v: value }).toString().slice(2);
    const bytes = Buffer.from(value, "utf8");
    const hex = bytes.toString("hex");
    variations.add(hex);
    variations.add(hex.toUpperCase());
    const percent = hex.replace(/../g, "%$&");
    for (const encoded of [encodeURIComponent(value), form, percent]) {
      variations.add(encoded);
      variations.add(
        encoded.replace(/%[A-Fa-f0-9]{2}/g, (v) => v.toLowerCase()),
      );
      variations.add(
        encoded.replace(/%[A-Fa-f0-9]{2}/g, (v) => v.toUpperCase()),
      );
    }
    addBase64(bytes);
    // Preserve browser btoa's single-byte form as well as UTF-8.
    if (/[\x80-\xff]/.test(value) && !/[^\x00-\xff]/.test(value))
      addBase64(Buffer.from(value, "latin1"));
    const bearer = "Bearer " + value;
    variations.add(bearer);
    addBase64(Buffer.from(bearer));
    for (const pair of [":" + value, value + ":"]) {
      const basic = "Basic " + Buffer.from(pair).toString("base64");
      variations.add(basic);
      addBase64(Buffer.from(basic));
    }
  }
  return [...variations];
}

/**
 * Recursively scans and replaces any occurrence of raw secret values
 * in text or parsed JSON objects (including object keys!),
 * as well as known credential patterns and high-entropy secrets.
 */
export function scrubSecretsFromPayload(
  payload: any,
  secretsToRedact: string[],
  enablePatternScanning = true,
  originalJson?: string,
): { sanitized: any; redactionsCount: number } {
  let redactionsCount = 0;

  // Build list of all variations for every known secret
  const allSecretTargets: string[] = [];
  for (const s of secretsToRedact) {
    if (s && s.length > 0) {
      allSecretTargets.push(...generateSecretVariations(s));
    }
  }

  const exactTargets = [...new Set(allSecretTargets)];
  const scalarTargets = new Set<unknown>();
  const structuredTargets = new Set<string>();
  for (const target of exactTargets) {
    try {
      const value: unknown = JSON.parse(target);
      if (
        value === null ||
        typeof value === "number" ||
        typeof value === "boolean" ||
        typeof value === "string"
      )
        scalarTargets.add(value);
      else structuredTargets.add(JSON.stringify(value));
    } catch {
      // Most credential representations are not complete JSON values.
    }
  }
  if (originalJson !== undefined) {
    // The caller has already validated this JSON. Bind matches inside primitive
    // tokens to their decoded values, including escaped strings. A match that
    // crosses token boundaries cannot be safely attributed to one primitive:
    // conservatively redact the entire body instead of losing the match.
    const matches = exactMatchEnds(originalJson);
    if (matches) {
      const tokens =
        /"(?:\\[\s\S]|[^"\\])*"|-?(?:0|[1-9]\d*)(?:\.\d+)?(?:[eE][+-]?\d+)?|true|false|null/g;
      let checked = 0;
      for (const match of originalJson.matchAll(tokens)) {
        const start = match.index;
        const end = start + match[0].length;
        let sensitive = false;
        for (; checked < end; checked++) {
          if (!matches[checked]) continue;
          if (checked < start || matches[checked] > end)
            return { sanitized: "[REDACTED_SECRET]", redactionsCount: 1 };
          sensitive = true;
        }
        if (sensitive) scalarTargets.add(JSON.parse(match[0]));
      }
      for (; checked < originalJson.length; checked++)
        if (matches[checked])
          return { sanitized: "[REDACTED_SECRET]", redactionsCount: 1 };
    }
  }

  function exactMatchEnds(text: string): Uint32Array | undefined {
    // Find every match against the original text, including overlapping matches.
    // One end offset per character bounds memory independently of match count.
    let matchEnds: Uint32Array | undefined;
    for (const target of exactTargets) {
      let start = text.indexOf(target);
      while (start !== -1) {
        let end = start + target.length;
        // Coalesce overlapping occurrences of this target before recording them.
        // Repetitive responses must not require examining every long match.
        let last = text.lastIndexOf(target, end - 1);
        while (last + target.length > end) {
          end = last + target.length;
          last = text.lastIndexOf(target, end - 1);
        }
        matchEnds ??= new Uint32Array(text.length);
        matchEnds[start] = Math.max(matchEnds[start], end);
        start = text.indexOf(target, end);
      }
    }
    return matchEnds;
  }

  function scrubString(text: string): string {
    if (scalarTargets.has(text)) {
      redactionsCount++;
      return "[REDACTED_SECRET]";
    }
    const matchEnds = exactMatchEnds(text);
    let result = text;
    if (matchEnds) {
      const pieces: string[] = [];
      let copied = 0;
      for (let start = 0; start < text.length; start++) {
        if (!matchEnds[start]) continue;
        let end = matchEnds[start];
        // Merge the full union before replacing; an earlier short match must
        // never hide a longer credential beginning inside it.
        for (let next = start + 1; next < end; next++)
          end = Math.max(end, matchEnds[next]);
        pieces.push(text.slice(copied, start), "[REDACTED_SECRET]");
        redactionsCount++;
        copied = end;
        start = end - 1;
      }
      pieces.push(text.slice(copied));
      result = pieces.join("");
    }

    // 2. Scan for well-known credential regexes
    if (enablePatternScanning) {
      for (const pattern of KNOWN_CREDENTIAL_PATTERNS) {
        if (pattern.regex.test(result)) {
          result = result.replace(pattern.regex, () => {
            redactionsCount++;
            return `[REDACTED:${pattern.name}]`;
          });
        }
      }

      // 3. Scan words with high entropy (>= 28 chars long and entropy >= 4.2)
      const words = result.split(/[\s"'{}[\],:]+/);
      for (const word of words) {
        if (word.length >= 28 && !word.startsWith("[REDACTED")) {
          const entropy = calculateShannonEntropy(word);
          if (entropy >= 4.2) {
            const wordRegex = new RegExp(escapeRegExp(word), "g");
            result = result.replace(wordRegex, "[REDACTED:HIGH_ENTROPY_TOKEN]");
            redactionsCount++;
          }
        }
      }
    }

    return result;
  }

  function walk(node: any, depth = 0): any {
    if (depth > 64) {
      redactionsCount++;
      return "[REDACTED:DEPTH_LIMIT]";
    }
    if (typeof node === "string") {
      return scrubString(node);
    }
    if (
      node === null ||
      typeof node === "number" ||
      typeof node === "boolean"
    ) {
      if (scalarTargets.has(node)) {
        redactionsCount++;
        return "[REDACTED_SECRET]";
      }
      const value = String(node);
      const scrubbed = scrubString(value);
      return scrubbed === value ? node : scrubbed;
    }
    if (
      originalJson !== undefined &&
      structuredTargets.size > 0 &&
      node !== null &&
      typeof node === "object"
    ) {
      try {
        if (structuredTargets.has(JSON.stringify(node))) {
          redactionsCount++;
          return "[REDACTED_SECRET]";
        }
      } catch {
        // An overdeep/unserializable structure cannot be compared safely.
        redactionsCount++;
        return "[REDACTED_SECRET]";
      }
    }
    if (Array.isArray(node)) {
      return node.map((item) => walk(item, depth + 1));
    }
    if (node !== null && typeof node === "object") {
      const copy: Record<string, any> = Object.create(null);
      for (const [k, v] of Object.entries(node)) {
        const sanitizedKey = scrubString(k);
        copy[sanitizedKey] = walk(v, depth + 1);
      }
      return copy;
    }
    return node;
  }

  const sanitized = walk(payload);
  return { sanitized, redactionsCount };
}

function escapeRegExp(string: string): string {
  return string.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}
