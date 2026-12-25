import { useEffect, useState } from "react";
import type { Audit } from "../api";
import { verifyChain, verifyCheckpoint, type ChainResult, type CheckpointResult } from "../ledger";
import { revealHidden } from "../text";
import { describe } from "./Incidents";

export function AuditExplorer({ audit }: { audit?: Audit }) {
  const [search, setSearch] = useState("");
  const [result, setResult] = useState<{ chain: ChainResult; checkpoint: CheckpointResult }>();
  useEffect(() => {
    if (!audit) return;
    let current = true;
    Promise.all([verifyChain(audit.items), verifyCheckpoint(audit.checkpoint, audit.keys, audit.items)])
      .then(([chain, checkpoint]) => current && setResult({ chain, checkpoint }));
    return () => { current = false; };
  }, [audit]);
  if (!audit) return <p>Loading the ledger…</p>;

  const words = search.toLowerCase().split(/\s+/).filter(Boolean);
  const items = audit.items.toReversed().filter((item) => {
    if (words.length === 0) return true;
    const text = item.entry ? JSON.stringify(item.entry).toLowerCase() : "";
    return words.every((word) => text.includes(word));
  });
  return (
    <>
      <h1>Audit</h1>
      {result && <Verdict {...result} />}
      <label>Search <input type="search" value={search} onChange={(e) => setSearch(e.target.value)} placeholder="Task, passport, event or service" /></label>
      <div className="scroll">
        <table>
          <thead><tr><th>#</th><th>Time</th><th>Event</th><th>Agent</th><th>Details</th><th>Hash</th></tr></thead>
          <tbody>
            {items.map(({ seq, entry, hash }) => (
              <tr key={seq} className={result?.chain.brokenAt === seq ? "broken" : undefined}>
                <td>{seq}</td>
                {entry ? (
                  <>
                    <td><time dateTime={entry.time}>{new Date(entry.time).toLocaleTimeString("en-GB")}</time></td>
                    <td><code>{entry.type}</code></td>
                    <td className="nowrap">{entry.subject.task ?? "–"}</td>
                    <td>{revealHidden(describe(entry))}</td>
                  </>
                ) : <td colSpan={4} className="muted">Not about your agents</td>}
                <td><code title={hash}>{hash.slice(0, 8)}</code></td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {items.length === 0 && <p>No entry matches.</p>}
    </>
  );
}

function Verdict({ chain, checkpoint }: { chain: ChainResult; checkpoint: CheckpointResult }) {
  if (chain.brokenAt !== null) {
    return <p role="alert" className="verdict bad">The ledger was changed: entry #{chain.brokenAt} does not fit the one before it.</p>;
  }
  if (checkpoint === "mismatch") {
    return <p role="alert" className="verdict bad">The ledger does not match the state signed by the passport authority.</p>;
  }
  return (
    <p className="verdict good">
      The chain is unbroken. Your browser recalculated {chain.recalculated} entries
      {chain.linkedOnly > 0 && ` and checked the links of ${chain.linkedOnly} that are not about your agents`}.{" "}
      {checkpoint === "valid" ? "It matches the state signed by the passport authority." : "This browser cannot check the authority's signature."}
    </p>
  );
}
