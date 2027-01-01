import type { AppController } from "../../app/useAppController";
import { formatTimestamp } from "../../ui/format";
import { PageHeader } from "../PageHeader";

function statusBadge(status: number): string {
  if (status >= 200 && status < 300) return "badge badge-success";
  if (status >= 400 && status < 500) return "badge badge-warn";
  if (status >= 500) return "badge badge-danger";
  return "badge";
}

export function AuditTab({ c }: { c: AppController }) {
  const { auditLogs } = c;
  return (
    <>
      <PageHeader
        title="Activity"
        description="Recent requests made with your keys. Values, bodies and query text are never recorded."
      />
      <section className="card" aria-label="Activity">
        {auditLogs.length === 0 ? (
          <p className="empty-state">
            <strong>Nothing yet.</strong>
            Requests appear here after an agent or CI job uses a key.
          </p>
        ) : (
          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr>
                  <th>Time</th>
                  <th>Name used</th>
                  <th>Website</th>
                  <th>Method</th>
                  <th>Status</th>
                </tr>
              </thead>
              <tbody>
                {auditLogs.map((log, i) => (
                  <tr key={i}>
                    <td className="subtle" style={{ whiteSpace: "nowrap" }}>
                      <time dateTime={log.at}>{formatTimestamp(log.at)}</time>
                    </td>
                    <td>
                      <code className="code-inline">{log.alias}</code>
                    </td>
                    <td className="break">{log.host}</td>
                    <td>{log.method || log.event?.replace(/_/g, " ")}</td>
                    <td>
                      <span className={statusBadge(log.status)}>
                        {log.status}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>
    </>
  );
}
