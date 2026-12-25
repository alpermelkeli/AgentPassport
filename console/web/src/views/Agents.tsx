import { useState } from "react";
import { api, type Action, type Agent, type Person } from "../api";
import { timeLeft } from "../text";

export function Agents({ agents, person, refresh }: { agents?: Agent[]; person: Person; refresh: () => void }) {
  if (!agents) return <p>Loading agents…</p>;
  return (
    <>
      <h1>{person.operator ? "All agents" : "My agents"}</h1>
      {agents.length === 0 && <p>No agents yet. A task you launch with <code>ax apply</code> appears here.</p>}
      {agents.map((agent) => <AgentCard key={agent.passport} agent={agent} refresh={refresh} />)}
    </>
  );
}

function AgentCard({ agent, refresh }: { agent: Agent; refresh: () => void }) {
  const expired = agent.expires * 1000 < Date.now();
  const status = agent.status === "active" && expired ? "expired" : agent.status;
  return (
    <article>
      <div className="title">
        <h2>{agent.task.name}</h2>
        <span className={`badge ${status}`}>{status}</span>
        {!agent.mine && <span className="muted">launched by {agent.principal}</span>}
        {status === "active" && <Revoke agent={agent} refresh={refresh} />}
      </div>
      <div className="columns">
        <dl>
          <dt>Passport</dt><dd><code>{agent.passport}</code></dd>
          <dt>Valid for</dt><dd>{status === "active" ? timeLeft(agent.expires * 1000, Date.now()) : "no longer valid"}</dd>
          <dt>Model</dt><dd>{agent.task.model ?? "not stated"}</dd>
          <dt>May reach</dt><dd>{agent.visa.hosts.join(", ")}</dd>
        </dl>
        <Trust scores={agent.scores} score={agent.score} />
      </div>
      <div className="scroll">
        <table>
          <thead><tr><th>Allowed action</th><th>Per request</th><th>Asks you above</th><th>Budget used</th></tr></thead>
          <tbody>{agent.visa.actions.map((a) => <ActionRow key={a.name} action={a} spent={agent.spent[a.name] ?? 0} />)}</tbody>
        </table>
      </div>
    </article>
  );
}

function ActionRow({ action, spent }: { action: Action; spent: number }) {
  const show = (m?: { value: number; currency: string }) => (m ? `${m.value.toLocaleString("en")} ${m.currency}` : "–");
  return (
    <tr>
      <td><code>{action.name}</code></td>
      <td>{show(action.per_request)}</td>
      <td>{show(action.approval_above ?? action.per_request)}</td>
      <td>
        {action.total ? (
          <>
            <meter min={0} max={action.total.value} high={action.total.value * 0.8} value={spent} aria-label={`${action.name} budget used`} />{" "}
            {spent.toLocaleString("en")} of {show(action.total)}
          </>
        ) : "–"}
      </td>
    </tr>
  );
}

function Trust({ scores, score }: { scores: number[]; score: number }) {
  const shown = scores.slice(-40);
  const x = (i: number) => (shown.length < 2 ? 0 : (i / (shown.length - 1)) * 200);
  const y = (s: number) => 58 - s * 56;
  const band = score >= 0.6 ? "Normal" : score >= 0.4 ? "Low: every change needs your approval" : "Too low: suspended";
  return (
    <figure>
      <figcaption>Trust score <strong>{score.toFixed(2)}</strong> <span className="muted">{band}</span></figcaption>
      <svg viewBox="0 0 200 60" preserveAspectRatio="none" role="img" aria-label={`Trust score history, now ${score.toFixed(2)}`}>
        <line x1="0" x2="200" y1={y(0.6)} y2={y(0.6)} className="step-up" />
        <line x1="0" x2="200" y1={y(0.4)} y2={y(0.4)} className="suspend" />
        <polyline points={shown.length < 2 ? `0,${y(score)} 200,${y(score)}` : shown.map((s, i) => `${x(i)},${y(s)}`).join(" ")} />
      </svg>
      <span className="muted small">Dashed lines: approval below 0.6, suspension below 0.4</span>
    </figure>
  );
}

function Revoke({ agent, refresh }: { agent: Agent; refresh: () => void }) {
  const [step, setStep] = useState<"idle" | "confirm" | "busy">("idle");
  const [error, setError] = useState<string>();
  async function revoke() {
    setStep("busy");
    try {
      await api(`/api/agents/${encodeURIComponent(agent.passport)}/revoke`, {});
      refresh();
    } catch (e) {
      setError((e as Error).message);
      setStep("idle");
    }
  }
  return (
    <span className="right">
      {error && <span role="alert" className="error">{error}</span>}
      {step === "idle" && <button onClick={() => setStep("confirm")}>Revoke passport</button>}
      {step !== "idle" && (
        <>
          <span>Stop {agent.task.name} for good?</span>
          <button className="danger" disabled={step === "busy"} onClick={revoke}>Revoke</button>
          <button disabled={step === "busy"} onClick={() => setStep("idle")}>Keep</button>
        </>
      )}
    </span>
  );
}
