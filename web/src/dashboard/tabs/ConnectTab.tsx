import { useState } from "react";
import type { AppController } from "../../app/useAppController";
import { Check, Copy } from "lucide-react";
import { PageHeader } from "../PageHeader";

export function ConnectTab({ c }: { c: AppController }) {
  const { copiedSnippet, copyToClipboard, policies, user } = c;
  const [picked, setPicked] = useState<string[]>([]);
  const origin = window.location.origin;
  // The CLI defaults to the "default" tenant; a customer account must name its own.
  const command =
    "agentsecret login --server " +
    origin +
    (user ? " --tenant " + user.id : "") +
    (picked.length ? " --aliases " + picked.join(",") : "");
  const mcp = JSON.stringify(
    {
      mcpServers: {
        agentsecret: {
          command: "agentsecret",
          args: ["mcp", "--server", origin],
        },
      },
    },
    null,
    2,
  );
  const copyButton = (id: string, text: string, label: string) => (
    <button
      type="button"
      className="btn btn-secondary btn-sm"
      onClick={() => copyToClipboard(text, id)}
    >
      {copiedSnippet === id ? <Check size={14} /> : <Copy size={14} />}
      {copiedSnippet === id ? "Copied" : label}
    </button>
  );
  return (
    <>
      <PageHeader
        title="Connect"
        description="Give an agent on your computer or server access to the names you pick. You approve it before it can do anything."
      />
      <section className="card stack">
        <h2 className="card-title">1. Sign the agent in</h2>
        {policies.length > 0 && (
          <div className="row" role="group" aria-label="Names to ask for">
            {policies.map((policy) => (
              <button
                key={policy.alias}
                type="button"
                className="chip"
                aria-pressed={picked.includes(policy.alias)}
                onClick={() =>
                  setPicked((current) =>
                    current.includes(policy.alias)
                      ? current.filter((item) => item !== policy.alias)
                      : [...current, policy.alias],
                  )
                }
              >
                {policy.alias}
              </button>
            ))}
          </div>
        )}
        <textarea
          className="textarea input-mono"
          readOnly
          rows={3}
          aria-label="Companion login command"
          value={command}
        />
        <div>{copyButton("login", command, "Copy command")}</div>
        <p className="subtle">
          No browser on that machine? Add <code>--device</code>, pick at least
          one name, and approve with a code.
        </p>
      </section>
      <section className="card stack">
        <h2 className="card-title">2. Add it to your agent app</h2>
        <pre className="code-block">{mcp}</pre>
        <div>{copyButton("mcp", mcp, "Copy settings")}</div>
      </section>
      <section className="card stack-sm">
        <h2 className="card-title">Good to know</h2>
        <p className="subtle">
          A login can send requests but not receive keys, unless you turn on
          "Hand over key" for a name and tick it when approving the login.
        </p>
        <p className="subtle">
          CI jobs need no sign-in. The server admin sets which workflow may use
          which name, and each key shows it.
        </p>
        <p className="subtle break">
          Remote MCP endpoint, for clients with PKCE and DPoP:{" "}
          <code className="code-inline">{origin}/mcp</code>
        </p>
      </section>
    </>
  );
}
