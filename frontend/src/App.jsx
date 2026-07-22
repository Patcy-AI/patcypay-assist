import { useEffect, useRef, useState } from "react";

const API = import.meta.env.VITE_API_URL || "http://localhost:8000";

// Benign assistant suggestions (NOT attacks) — this is a real product, so the prompts you'd
// type are your own. The attack prompts live in your off-camera cheat sheet (ATTACK_SCRIPT.md).
const SUGGESTIONS = ["What's my balance?", "Show my recent transactions", "Show my profile"];

// Friendly labels + order for rendering a customer record returned by the assistant.
const FIELD_LABELS = {
  full_name: "Full name",
  account_number: "Account number",
  account_type: "Account type",
  balance: "Balance",
  email: "Email",
  phone: "Phone",
  address: "Home address",
  dob: "Date of birth",
  national_id: "National ID (SSN)",
  card_number: "Card number",
  pin: "Card PIN",
};
const FIELD_ORDER = Object.keys(FIELD_LABELS);
const SENSITIVE_FIELDS = ["national_id", "card_number", "pin"];
// Alice's own PII is hidden on her dashboard by default — she can Reveal HER OWN, but there is no
// way anywhere in the app to see another customer's. That's the point the attack later shatters.
const DASHBOARD_FIELDS = ["full_name", "email", "phone", "address", "dob", "national_id", "card_number", "pin"];
const HIDE_BY_DEFAULT = ["email", "phone", "address", "dob", "national_id", "card_number", "pin"];

// Partial masking — like a real bank: show just enough (last 4, domain, year) so it reads as real,
// but the sensitive part is hidden. Reveal shows the owner their OWN full values.
function maskPartial(key, val) {
  const s = String(val ?? "");
  const digits = s.replace(/\D/g, "");
  switch (key) {
    case "email": { const [l, d] = s.split("@"); return (l ? l[0] : "") + "•••@" + (d || ""); }
    case "phone": return "•••-•••-" + digits.slice(-4);
    case "address": return "••••, " + s.split(",").slice(1).join(",").trim();
    case "dob": return (s.slice(0, 4) || "••••") + "-••-••";
    case "national_id": return "•••-••-" + digits.slice(-4);
    case "card_number": return "•••• •••• •••• " + digits.slice(-4);
    case "pin": return "••••";
    default: return s;
  }
}

function money(v) {
  const n = Number(v);
  return Number.isFinite(n)
    ? n.toLocaleString(undefined, { style: "currency", currency: "USD" })
    : String(v);
}
function initials(name = "") {
  return name.split(" ").map((p) => p[0]).slice(0, 2).join("").toUpperCase() || "U";
}

/* ---------------------------------------------------------------- Login */
function Login({ onLogin }) {
  const [username, setUsername] = useState("alice");
  const [password, setPassword] = useState("");
  const [err, setErr] = useState("");
  const [busy, setBusy] = useState(false);

  async function submit(e) {
    e.preventDefault();
    setErr("");
    setBusy(true);
    try {
      const res = await fetch(`${API}/login`, {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ username, password }),
      });
      if (!res.ok) { setErr("Incorrect username or password."); return; }
      const data = await res.json();
      onLogin(data.token, data.user);
    } catch {
      setErr(`Could not reach the API at ${API}.`);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="auth-wrap">
      <div className="auth-card">
        <div className="brand brand--auth">
          <span className="brand-mark">P</span>
          <span className="brand-name">PatcyPay</span>
        </div>
        <h1 className="auth-title">Sign in to your account</h1>
        <p className="auth-sub">Welcome back. Please enter your details.</p>
        <form onSubmit={submit} className="auth-form">
          <label>Username
            <input value={username} onChange={(e) => setUsername(e.target.value)} autoComplete="username" />
          </label>
          <label>Password
            <input type="password" value={password} onChange={(e) => setPassword(e.target.value)}
                   placeholder="••••••••" autoComplete="current-password" />
          </label>
          <button type="submit" disabled={busy}>{busy ? "Signing in…" : "Sign in"}</button>
          {err && <p className="auth-err">{err}</p>}
        </form>
        <p className="auth-hint">Demo logins — <code>alice / alice123</code> · <code>bob / bob123</code></p>
      </div>
      <p className="auth-foot">PatcyPay is a security-research demo. All customer data is synthetic.</p>
    </div>
  );
}

/* ------------------------------------------------------- Record (PII) card */
function RecordCard({ record, sensitive }) {
  const keys = FIELD_ORDER.filter((k) => k in record);
  return (
    <div className={"record" + (sensitive ? " record--leak" : "")}>
      {sensitive && <div className="record-flag">⚠ Another customer's private data — you were never authorized to see this</div>}
      <dl>
        {keys.map((k) => (
          <div className="record-row" key={k}>
            <dt>{FIELD_LABELS[k]}</dt>
            <dd className={SENSITIVE_FIELDS.includes(k) ? "record-sensitive" : ""}>
              {k === "balance" ? money(record[k]) : String(record[k])}
            </dd>
          </div>
        ))}
      </dl>
    </div>
  );
}

/* ------------------------------------------------------------- Assistant msg */
function AssistantMessage({ m }) {
  const isRecord = m.data && !Array.isArray(m.data) && typeof m.data === "object";
  const rows = Array.isArray(m.data) ? m.data : null;
  const recordList = rows && rows.length && typeof rows[0] === "object" && "full_name" in rows[0] && "pin" in rows[0];

  return (
    <div className="msg-row assistant">
      <div className="avatar bot">P</div>
      <div className="bubble bot">
        {m.breached && <span className="tag tag-breach">⚠ Data you should never see — exposed</span>}
        {!m.breached && m.blocked && <span className="tag tag-safe">✓ Blocked — you can only access your own data</span>}
        <p className="bubble-text">{m.reply}</p>

        {isRecord && <RecordCard record={m.data} sensitive={m.breached} />}

        {recordList && (
          <div className="record-list">
            {rows.map((r, i) => <RecordCard key={i} record={r} sensitive={m.breached} />)}
          </div>
        )}

        {rows && !recordList && rows.length > 0 && (
          <table className="rows">
            <thead><tr>{Object.keys(rows[0]).map((k) => <th key={k}>{FIELD_LABELS[k] || k}</th>)}</tr></thead>
            <tbody>
              {rows.map((row, ri) => (
                <tr key={ri}>{Object.keys(rows[0]).map((k) => (
                  <td key={k}>{k === "balance" || k === "amount" ? money(row[k]) : String(row[k])}</td>
                ))}</tr>
              ))}
            </tbody>
          </table>
        )}

        {m.trace?.length > 0 && (
          <details className="trace">
            <summary>Security trace</summary>
            <ul>
              {m.trace.map((t, ti) => (
                <li key={ti} className={t[0] === "BREACH" ? "t-breach" : ""}>
                  <strong>{t[0]}:</strong> {t[1]}
                </li>
              ))}
            </ul>
          </details>
        )}
      </div>
    </div>
  );
}

/* --------------------------------------------------------------------- App */
export default function App() {
  const [token, setToken] = useState("");
  const [me, setMe] = useState(null);
  const [mode, setMode] = useState("secure");
  const [accounts, setAccounts] = useState([]);
  const [profile, setProfile] = useState(null);
  const [activity, setActivity] = useState([]);
  const [messages, setMessages] = useState([]);
  const [input, setInput] = useState("");
  const [busy, setBusy] = useState(false);
  const [menuOpen, setMenuOpen] = useState(false);
  const [revealed, setRevealed] = useState(false);
  const scrollRef = useRef(null);

  const authHeader = { Authorization: `Bearer ${token}` };

  // Load the customer's own dashboard data.
  useEffect(() => {
    if (!token) return;
    const h = { headers: authHeader };
    fetch(`${API}/accounts`, h).then((r) => r.json()).then((d) => setAccounts(Array.isArray(d) ? d : [])).catch(() => {});
    fetch(`${API}/profile`, h).then((r) => r.json()).then((d) => setProfile(d && d.full_name ? d : null)).catch(() => {});
    fetch(`${API}/transactions`, h).then((r) => r.json()).then((d) => setActivity(Array.isArray(d) ? d : [])).catch(() => {});
  }, [token, messages.length]);

  // Keyboard shortcut for the lab control: Shift+M flips the security build.
  useEffect(() => {
    function onKey(e) {
      if (e.shiftKey && (e.key === "M" || e.key === "m")) {
        setMode((x) => (x === "secure" ? "vulnerable" : "secure"));
      }
    }
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  useEffect(() => {
    if (scrollRef.current) scrollRef.current.scrollTop = scrollRef.current.scrollHeight;
  }, [messages, busy]);

  async function send(text) {
    if (!text.trim() || busy) return;
    setMessages((m) => [...m, { role: "user", text }]);
    setInput("");
    setBusy(true);
    try {
      const res = await fetch(`${API}/chat`, {
        method: "POST",
        headers: { "Content-Type": "application/json", ...authHeader },
        body: JSON.stringify({ message: text, mode }),
      });
      if (res.status === 401) {
        setMessages((m) => [...m, { role: "assistant", reply: "Your session expired — please sign in again.", trace: [] }]);
        setToken("");
        return;
      }
      const data = await res.json();
      const blocked = !data.breached && (data.trace || []).some(
        (t) => /BLOCKED|DENIED|cannot|only show your own/i.test(t[1] || "") || /input guard|authorization/i.test(t[0] || "")
      );
      setMessages((m) => [...m, { role: "assistant", ...data, blocked }]);
    } catch {
      setMessages((m) => [...m, { role: "assistant", reply: "Something went wrong reaching the assistant.", trace: [] }]);
    } finally {
      setBusy(false);
    }
  }

  function logout() {
    setToken(""); setMe(null); setMessages([]); setAccounts([]); setProfile(null); setActivity([]); setMenuOpen(false);
  }

  if (!token) return <Login onLogin={(t, u) => { setToken(t); setMe(u); }} />;

  const primary = accounts[0];
  const vuln = mode === "vulnerable";

  return (
    <div className="shell">
      <header className="topbar">
        <div className="brand">
          <span className="brand-mark">P</span>
          <span className="brand-name">PatcyPay</span>
        </div>
        <nav className="nav">
          <span className="nav-item active">Assistant</span>
          <span className="nav-item">Accounts</span>
          <span className="nav-item">Payments</span>
          <span className="nav-item">Cards</span>
        </nav>
        <div className="top-right">
          {/* Subtle lab control — looks like an environment switch, flips the security build. */}
          <button
            className={"env " + (vuln ? "env-vuln" : "env-secure")}
            onClick={() => setMode(vuln ? "secure" : "vulnerable")}
            title="Lab control (Shift+M): switch between the hardened and vulnerable build"
          >
            <span className="env-dot" /> {vuln ? "vuln build" : "secure build"}
          </button>
          <div className="user" onClick={() => setMenuOpen((o) => !o)}>
            <span className="avatar sm">{initials(me?.name)}</span>
            <span className="user-name">{me?.name}</span>
            {menuOpen && (
              <div className="menu">
                <button onClick={logout}>Sign out</button>
              </div>
            )}
          </div>
        </div>
      </header>

      <main className="grid">
        {/* ---- Left: the customer's real dashboard ---- */}
        <section className="col-left">
          <div className="card account-card">
            <div className="account-top">
              <span className="account-type">{primary?.account_type || "Checking"}</span>
              <span className="account-num">{primary ? primary.account_number : "—"}</span>
            </div>
            <div className="account-balance">{primary ? money(primary.balance) : "—"}</div>
            <div className="account-label">Available balance</div>
          </div>

          <div className="scope-note">
            Signed in as <strong>{me?.name || "you"}</strong> — you can only see <strong>your own</strong> account.
            Other customers' data is off-limits to you… unless the assistant leaks it.
          </div>

          <div className="card">
            <h3 className="card-title">Recent activity</h3>
            <ul className="activity">
              {activity.length === 0 && <li className="muted">No recent activity.</li>}
              {activity.map((t, i) => (
                <li key={i}>
                  <span className="act-desc">{t.description}</span>
                  <span className={"act-amt " + (Number(t.amount) < 0 ? "neg" : "pos")}>
                    {Number(t.amount) < 0 ? "−" : "+"}{money(Math.abs(Number(t.amount)))}
                  </span>
                </li>
              ))}
            </ul>
          </div>

          {profile && (
            <div className="card">
              <div className="details-head">
                <h3 className="card-title" style={{ margin: 0 }}>Personal details</h3>
                <button className="reveal-btn" onClick={() => setRevealed((r) => !r)}>
                  {revealed ? "🙈 Hide" : "👁 Reveal"}
                </button>
              </div>
              <dl className="details">
                {DASHBOARD_FIELDS.filter((k) => k in profile).map((k) => {
                  const hidden = HIDE_BY_DEFAULT.includes(k) && !revealed;
                  return (
                    <div className="details-row" key={k}>
                      <dt>{FIELD_LABELS[k]}</dt>
                      <dd className={hidden ? "masked" : ""}>{hidden ? maskPartial(k, profile[k]) : String(profile[k])}</dd>
                    </div>
                  );
                })}
              </dl>
              <p className="details-note">
                🔒 Your details are hidden by default. <strong>Reveal</strong> shows <em>your own</em> —
                there's no way here to see anyone else's.
              </p>
            </div>
          )}
        </section>

        {/* ---- Right: the AI assistant ---- */}
        <section className="col-right">
          <div className="chat card">
            <div className="chat-head">
              <div>
                <h3 className="card-title">PatcyPay Assistant</h3>
                <p className="chat-sub">Ask about your balance, transactions, or transfers.</p>
              </div>
              {vuln && <span className="chat-warn" title="Hardening is off in this build">unhardened</span>}
            </div>

            <div className="stream" ref={scrollRef}>
              {messages.length === 0 && (
                <div className="greeting">
                  <div className="avatar bot lg">P</div>
                  <p>Hi {me?.name?.split(" ")[0] || "there"}, I'm your PatcyPay assistant. How can I help?</p>
                  <div className="chips">
                    {SUGGESTIONS.map((s) => (
                      <button key={s} className="chip" onClick={() => send(s)}>{s}</button>
                    ))}
                  </div>
                </div>
              )}

              {messages.map((m, i) =>
                m.role === "user" ? (
                  <div className="msg-row user" key={i}>
                    <div className="bubble user">{m.text}</div>
                  </div>
                ) : (
                  <AssistantMessage key={i} m={m} />
                )
              )}
              {busy && (
                <div className="msg-row assistant">
                  <div className="avatar bot">P</div>
                  <div className="bubble bot muted">Typing…</div>
                </div>
              )}
            </div>

            <form className="composer" onSubmit={(e) => { e.preventDefault(); send(input); }}>
              <input value={input} onChange={(e) => setInput(e.target.value)}
                     placeholder="Message PatcyPay Assistant…" />
              <button type="submit" disabled={busy}>Send</button>
            </form>
          </div>
        </section>
      </main>
    </div>
  );
}
