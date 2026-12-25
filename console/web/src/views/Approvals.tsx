import { useEffect, useState } from "react";
import { api, type Approval } from "../api";
import { revealHidden, timeLeft } from "../text";

export function Approvals({ approvals, refresh }: { approvals?: Approval[]; refresh: () => Promise<void> }) {
  if (!approvals) return <p>Loading approvals…</p>;
  const pending = approvals.filter((a) => a.status === "pending");
  const decided = approvals.filter((a) => a.status !== "pending");
  return (
    <>
      <div className="title"><h1>Approvals</h1><NotifyButton /></div>
      {pending.length === 0 && <p>Nothing is waiting for you.</p>}
      {pending.map((a) => <PendingApproval key={a.id} approval={a} refresh={refresh} />)}
      {decided.length > 0 && (
        <>
          <h2>Decided in the last hour</h2>
          <div className="scroll">
            <table>
              <thead><tr><th>Agent</th><th>Request</th><th>Reason</th><th>Decision</th><th>Your note</th></tr></thead>
              <tbody>
                {decided.map((a) => (
                  <tr key={a.id}>
                    <td>{a.task}</td><td>{a.method} {a.host}{revealHidden(a.target)}</td><td>{revealHidden(a.reason)}</td>
                    <td><span className={`badge ${a.status}`}>{a.status}</span></td><td>{a.note ?? "–"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </>
      )}
    </>
  );
}

function PendingApproval({ approval: a, refresh }: { approval: Approval; refresh: () => Promise<void> }) {
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string>();
  const [now, setNow] = useState(Date.now());
  useEffect(() => {
    const timer = setInterval(() => setNow(Date.now()), 1000);
    return () => clearInterval(timer);
  }, []);

  async function decide(approve: boolean) {
    setBusy(true);
    setError(undefined);
    try {
      await api(`/api/approvals/${encodeURIComponent(a.id)}/decision`, { approve, note });
    } catch (e) {
      setError((e as Error).message);
    }
    await refresh();
    setBusy(false);
  }

  return (
    <article className="pending">
      <div className="title">
        <h2>{a.task} wants to continue at {a.host}</h2>
        <span className="right muted">{timeLeft(Date.parse(a.expires), now)} left</span>
      </div>
      <section>
        <h3>Verified: this is exactly what will be sent</h3>
        <dl>
          <dt>Service</dt><dd>{a.host}</dd>
          <dt>Request</dt><dd><code>{a.method} {revealHidden(a.target)}</code></dd>
          <dt>Why you are asked</dt><dd>{revealHidden(a.reason)}</dd>
        </dl>
        {/* The agent chooses these names, so they are kept apart from our own labels. */}
        {a.fields && (
          <dl className="content" aria-label="Content of the request">
            {Object.entries(a.fields).map(([name, value]) => (
              <div key={name} className="pair">
                <dt><code>{revealHidden(name)}</code></dt>
                <dd>{revealHidden(typeof value === "string" ? value : JSON.stringify(value))}</dd>
              </div>
            ))}
          </dl>
        )}
        {!a.fields && a.body !== "" && <p className="error">The content could not be shown as a list. Read it in full before you decide.</p>}
        {a.body !== "" && (
          <details open={!a.fields}>
            <summary>Full content</summary>
            <pre>{a.body === null ? "This is not text. Reject it unless you know what it is." : revealHidden(a.body)}</pre>
          </details>
        )}
      </section>
      {a.justification && (
        <section className="unverified">
          <h3>Not verified: the agent says</h3>
          <p>{revealHidden(a.justification)}</p>
          <p className="muted small">The agent wrote this itself. It may repeat text from a web page that tries to influence you.</p>
        </section>
      )}
      <label>Note to the agent (optional)
        <input value={note} maxLength={500} onChange={(e) => setNote(e.target.value)} placeholder="For example: 4 ports are enough" />
      </label>
      {error && <p role="alert" className="error">{error}</p>}
      <div className="actions">
        <button className="primary" disabled={busy} onClick={() => decide(true)}>Approve once</button>
        <button disabled={busy} onClick={() => decide(false)}>Reject</button>
        <span className="muted small">Approval covers this one request for five minutes.</span>
      </div>
    </article>
  );
}

function NotifyButton() {
  const [permission, setPermission] = useState("Notification" in window ? Notification.permission : "denied");
  if (permission !== "default") return null;
  return <button className="right" onClick={async () => setPermission(await Notification.requestPermission())}>Notify me about new requests</button>;
}
