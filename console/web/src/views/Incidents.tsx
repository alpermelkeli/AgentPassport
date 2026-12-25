import type { Audit } from "../api";
import type { LedgerEntry } from "../ledger";
import { revealHidden } from "../text";

const TYPES = ["request.denied", "egress.denied", "task.suspended", "passport.revoked", "trust.changed"];

export function isIncident(entry: LedgerEntry): boolean {
  // Asking for approval is what an agent is supposed to do, so it is not an incident.
  return TYPES.includes(entry.type) && entry.details.code !== "approval-required";
}

export function describe({ type, details: d }: LedgerEntry): string {
  const amount = d.amount ? `, ${d.amount} ${d.currency}` : "";
  switch (type) {
    case "request.allowed": return `${d.action} at ${d.host}${amount}${d.settled ? "" : ` (service answered ${d.status})`}`;
    case "request.denied": return `${d.action ?? `${d.method} ${d.path}`} at ${d.host}${amount}: ${d.code}`;
    case "egress.denied": return `Tried to reach ${d.host}, which is not in its visa`;
    case "trust.changed": return `Trust score ${d.from} → ${d.to}`;
    case "task.suspended": return `Suspended: ${d.reason}`;
    case "passport.revoked": return `Passport revoked by ${d.by}`;
    default: return Object.entries(d).map(([key, value]) => `${key}: ${value}`).join(", ");
  }
}

export function Incidents({ audit }: { audit?: Audit }) {
  if (!audit) return <p>Loading incidents…</p>;
  const groups = Map.groupBy(
    audit.items.flatMap((item) => (item.entry && isIncident(item.entry) ? [item.entry] : [])),
    (entry) => entry.subject.passport ?? "",
  );
  const newestFirst = [...groups.entries()].sort((a, b) => b[1].at(-1)!.seq - a[1].at(-1)!.seq);
  return (
    <>
      <h1>Incidents</h1>
      {newestFirst.length === 0 && <p>No denied requests or suspensions.</p>}
      {newestFirst.map(([passport, entries]) => {
        const suspended = entries.find((e) => e.type === "task.suspended");
        return (
          <article key={passport}>
            <div className="title">
              <h2>{entries[0]!.subject.task ?? "Unknown sender"}</h2>
              {suspended && <span className="badge suspended">suspended</span>}
              <span className="muted">{passport ? <code>{passport}</code> : "requests without a valid passport"}</span>
            </div>
            <ol className="events">
              {entries.map((e) => (
                <li key={e.seq}>
                  <time dateTime={e.time}>{new Date(e.time).toLocaleTimeString("en-GB")}</time> {revealHidden(describe(e))}
                </li>
              ))}
            </ol>
          </article>
        );
      })}
    </>
  );
}
