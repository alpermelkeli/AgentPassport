import { usePolling, type Agent, type Audit, type Operator } from "../api";

export function OperatorView({ agents, audit }: { agents?: Agent[]; audit?: Audit }) {
  const { data, error } = usePolling<Operator>("/api/operator");
  if (error) return <p role="alert" className="error">{error}</p>;
  if (!data || !agents || !audit) return <p>Loading…</p>;
  const count = (status: Agent["status"]) => agents.filter((a) => a.status === status).length;
  const events = (type: string) => audit.items.filter((i) => i.entry?.type === type && i.entry.details.code !== "approval-required").length;
  const numbers: [string, number][] = [
    ["Active agents", count("active")], ["Suspended", count("suspended")], ["Revoked", count("revoked")],
    ["Requests allowed", events("request.allowed")], ["Requests denied", events("request.denied") + events("egress.denied")],
  ];
  return (
    <>
      <h1>Operator</h1>
      <dl className="numbers">{numbers.map(([name, value]) => <div key={name}><dt>{name}</dt><dd>{value}</dd></div>)}</dl>
      <p className="muted small">Requests are counted over the newest {audit.items.length} ledger entries. Revoke agents on the Agents page.</p>
      <h2>Policies</h2>
      {data.policies.map((policy) => (
        <article key={String(policy.name)}>
          <h3>{String(policy.name)}</h3>
          <dl>
            {Object.entries(policy).filter(([key]) => key !== "name").map(([key, value]) => (
              <div key={key} className="pair"><dt>{key}</dt><dd>{Array.isArray(value) ? value.join(", ") : String(value)}</dd></div>
            ))}
          </dl>
        </article>
      ))}
      <h2>Gateway bindings</h2>
      <div className="scroll">
        <table>
          <thead><tr><th>Gateway</th><th>Sandboxes may reach</th><th>State</th></tr></thead>
          <tbody>{data.gateways.map((g) => <tr key={g.name}><td><code>{g.name}</code></td><td>{g.egress.join(", ")}</td><td>{g.ready ? "ready" : "not ready"}</td></tr>)}</tbody>
        </table>
      </div>
    </>
  );
}
