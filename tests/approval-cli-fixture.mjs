// Reuse the offline device session and intercept only capability issuance.
import "./workload-cli-fixture.mjs";

const fetchFixture = globalThis.fetch;
globalThis.fetch = async (input, init) => {
  const response = await fetchFixture(input, init);
  const url = new URL(input);
  if (url.pathname !== "/api/agent/proxy-capabilities") return response;
  const { mode } = JSON.parse(process.env.REQUEST_FIXTURE);
  const marker = "SYNTHETIC_LEAK_CANARY";
  const review = url.origin + "/oauth/connector-approval?id=" + "r".repeat(43);
  const approval_url =
    {
      external: "https://untrusted.example.test/" + marker,
      suffix: review + "&data=" + marker,
      control: review + "\n" + marker,
      path: url.origin + "/oauth/connector-approval-other?id=" + marker,
    }[mode] ?? review;
  if (mode === "malformed") return new Response(marker, { status: 403 });
  return Response.json(
    {
      error: mode === "other" ? "policy_denied" : "approval_required",
      approval_url,
      detail: marker,
    },
    { status: mode === "wrong-status" ? 401 : 403 },
  );
};
