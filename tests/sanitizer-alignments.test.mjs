import assert from "node:assert/strict";
import { test } from "node:test";
import "tsx/esm";

const { allowResponseFields, scrubSecretsFromPayload } =
  await import("../src/security/sanitizer.ts");
const canary = "q~?9>?x7!b3";
const encoded = (text, encoding = "base64") =>
  Buffer.from(text).toString(encoding);

function refuses(value) {
  // Disable pattern/entropy matching to prove that the exact target caught it.
  const { sanitized, redactionsCount } = scrubSecretsFromPayload(
    value,
    [canary],
    false,
  );
  assert.ok(redactionsCount > 0);
  assert.ok(!sanitized.includes(canary) && !sanitized.includes(value));
  assert.throws(
    () =>
      allowResponseFields(
        JSON.stringify({ result: value }),
        new Headers(),
        [canary],
        ["result"],
      ),
    (error) =>
      error.message === "unsafe_upstream_response" &&
      !String(error).includes(canary) &&
      !String(error).includes(value),
  );
}

test("short credential echoes inside encoded authorization and basic payloads are rejected", () => {
  refuses(encoded("Authorization: Bearer " + canary));
  refuses(encoded("user:" + canary));
  for (const header of [
    "Bearer " + canary,
    "Basic " + encoded(":" + canary),
    "Basic " + encoded(canary + ":"),
  ]) {
    refuses(header);
    refuses(encoded("Authorization: " + header));
    assert.ok(
      scrubSecretsFromPayload(header, [canary], false).sanitized ===
        "[REDACTED_SECRET]",
    );
  }
});

test("both base64 alphabets detect all offsets with unrelated bytes on both sides", () => {
  for (const encoding of ["base64", "base64url"])
    for (const offset of [0, 1, 2])
      refuses(encoded("abc" + "z".repeat(offset) + canary + "xyz", encoding));
  assert.equal(
    scrubSecretsFromPayload(encoded("unrelated"), [canary], false)
      .redactionsCount,
    0,
  );
});
