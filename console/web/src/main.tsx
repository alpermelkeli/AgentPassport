import { StrictMode, useEffect, useRef, useState } from "react";
import { createRoot } from "react-dom/client";
import { api, ApiError, usePolling, type Agent, type Approval, type Audit, type Person } from "./api";
import { Agents } from "./views/Agents";
import { Approvals } from "./views/Approvals";
import { AuditExplorer } from "./views/AuditExplorer";
import { Incidents } from "./views/Incidents";
import { OperatorView } from "./views/OperatorView";
import "./style.css";

function App() {
  const [person, setPerson] = useState<Person | null>();
  const [error, setError] = useState<string>();
  useEffect(() => {
    api<Person>("/api/me").then(setPerson, (e) =>
      e instanceof ApiError && e.status === 401 ? setPerson(null) : setError("The console cannot be reached."));
  }, []);
  if (error) return <main className="center"><p role="alert">{error}</p></main>;
  if (person === undefined) return null;
  return person ? <Console person={person} /> : <SignIn />;
}

function SignIn() {
  const failed = new URLSearchParams(location.search).get("login") === "failed";
  return (
    <main className="center">
      <h1>AgentPassport console</h1>
      <p>See what your agents are doing, approve what they ask for, and stop them.</p>
      {failed && <p role="alert" className="error">Signing in did not work. Please try again.</p>}
      <a className="button primary" href="/oauth2/authorization/sso">Sign in with your university account</a>
    </main>
  );
}

const TABS = { agents: "Agents", approvals: "Approvals", incidents: "Incidents", audit: "Audit", operator: "Operator" };
type Tab = keyof typeof TABS;

function currentTab(person: Person): Tab {
  const tab = location.hash.slice(1);
  return tab in TABS && (tab !== "operator" || person.operator) ? (tab as Tab) : "agents";
}

function Console({ person }: { person: Person }) {
  const [tab, setTab] = useState(() => currentTab(person));
  useEffect(() => {
    const update = () => setTab(currentTab(person));
    addEventListener("hashchange", update);
    return () => removeEventListener("hashchange", update);
  }, [person]);
  const agents = usePolling<Agent[]>("/api/agents");
  const approvals = usePolling<Approval[]>("/api/approvals");
  const audit = usePolling<Audit>("/api/audit");
  const pending = approvals.data?.filter((a) => a.status === "pending") ?? [];
  useNotifications(pending);
  const error = agents.error ?? approvals.error ?? audit.error;

  return (
    <>
      <header>
        <strong>AgentPassport</strong>
        <nav aria-label="Main">
          {(Object.keys(TABS) as Tab[]).filter((t) => t !== "operator" || person.operator).map((t) => (
            <a key={t} href={`#${t}`} aria-current={t === tab ? "page" : undefined}>
              {TABS[t]}
              {t === "approvals" && pending.length > 0 && <span className="count">{pending.length}</span>}
            </a>
          ))}
        </nav>
        <span className="person">{person.name}</span>
        <button onClick={() => api("/logout", {}).then(() => location.assign("/"))}>Sign out</button>
      </header>
      <main>
        {error && <p role="alert" className="error">{error}</p>}
        {tab === "agents" && <Agents agents={agents.data} person={person} refresh={agents.refresh} />}
        {tab === "approvals" && <Approvals approvals={approvals.data} refresh={approvals.refresh} />}
        {tab === "incidents" && <Incidents audit={audit.data} />}
        {tab === "audit" && <AuditExplorer audit={audit.data} />}
        {tab === "operator" && <OperatorView agents={agents.data} audit={audit.data} />}
      </main>
    </>
  );
}

/** Works while the console is open in a tab; real push messages would need a push service. */
function useNotifications(pending: Approval[]) {
  const known = useRef(new Set<string>());
  useEffect(() => {
    document.title = pending.length > 0 ? `(${pending.length}) AgentPassport console` : "AgentPassport console";
    for (const approval of pending) {
      if (!known.current.has(approval.id) && document.hidden && "Notification" in window && Notification.permission === "granted") {
        new Notification("An agent asks for approval", { body: `${approval.task} at ${approval.host}: ${approval.reason}` });
      }
      known.current.add(approval.id);
    }
  }, [pending]);
}

createRoot(document.getElementById("root")!).render(<StrictMode><App /></StrictMode>);
