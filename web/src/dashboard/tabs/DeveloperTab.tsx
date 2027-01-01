import type { AppController } from "../../app/useAppController";
import { ExecutorsGrantsPanel } from "../policies/ExecutorsGrantsPanel";
import { PageHeader } from "../PageHeader";

export function DeveloperTab({ c }: { c: AppController }) {
  return (
    <>
      <PageHeader
        title="Developer tools"
        description="Protected browser executors. Most people never need this."
      />
      <ExecutorsGrantsPanel c={c} />
    </>
  );
}
