import { useCallback, useEffect, useState } from "react";
import {
  callApi,
  fetchSession,
  fetchStatus,
  LOGIN_ERRORS,
  loginUrl,
  type ApiResult,
  type Claims,
  type SessionInfo,
  type SessionResponse,
  type Status,
} from "./api.ts";

type Tab = "identity" | "token" | "api" | "status";

const TIME_CLAIMS = new Set(["iat", "exp", "auth_time", "nbf"]);

function formatValue(key: string, value: unknown): string {
  if (TIME_CLAIMS.has(key) && typeof value === "number") {
    return `${value}  (${new Date(value * 1000).toLocaleString()})`;
  }
  return typeof value === "string" ? value : JSON.stringify(value);
}

function ClaimsTable({ claims }: { claims: Claims }) {
  const entries = Object.entries(claims);
  if (entries.length === 0) return <p className="muted">No claims.</p>;
  return (
    <table className="claims">
      <tbody>
        {entries.map(([key, value]) => (
          <tr key={key}>
            <th>{key}</th>
            <td>
              <code>{formatValue(key, value)}</code>
            </td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

function useCountdown(iso: string): string {
  const [now, setNow] = useState(() => Date.now());
  useEffect(() => {
    const id = window.setInterval(() => setNow(Date.now()), 1000);
    return () => window.clearInterval(id);
  }, []);
  const seconds = Math.max(0, Math.round((new Date(iso).getTime() - now) / 1000));
  return seconds === 0 ? "expired (refreshed on next API call)" : `${Math.floor(seconds / 60)}m ${seconds % 60}s`;
}

function TokenPanel({ info }: { info: SessionInfo }) {
  const remaining = useCountdown(info.accessToken.expiresAt);
  return (
    <section className="card">
      <h2>Access token</h2>
      <p className="muted">
        Held by the BFF, never by the browser. Claims are decoded for display only; the API validates the token.
      </p>
      <dl className="facts">
        <dt>Audience (resource)</dt>
        <dd><code>{info.api.resource}</code></dd>
        <dt>Granted scope</dt>
        <dd><code>{info.accessToken.scope || "(none)"}</code></dd>
        <dt>Expires in</dt>
        <dd>{remaining}</dd>
        <dt>Refresh token</dt>
        <dd>{info.accessToken.refreshable ? "Yes (rotated on every use)" : "No"}</dd>
      </dl>
      <ClaimsTable claims={info.accessToken.claims} />
    </section>
  );
}

function IdentityPanel({ info }: { info: SessionInfo }) {
  return (
    <section className="card">
      <h2>Signed-in user</h2>
      <dl className="facts">
        <dt>App session started</dt>
        <dd>{new Date(info.session.createdAt).toLocaleString()}</dd>
        <dt>App session ends by</dt>
        <dd>{new Date(info.session.expiresAt).toLocaleString()} (idle or absolute limit)</dd>
      </dl>
      <h3>ID token claims</h3>
      <ClaimsTable claims={info.user} />
    </section>
  );
}

const PRESETS = [
  { label: "Who am I", method: "GET", path: "v1/whoami" },
  { label: "List orders (orders.read)", method: "GET", path: "v1/orders" },
  { label: "Create order (orders.write)", method: "POST", path: "v1/orders", body: '{\n  "item": "laptop",\n  "quantity": 1\n}' },
];

function ApiPanel({ info, onSessionEnded }: { info: SessionInfo; onSessionEnded: () => void }) {
  const [method, setMethod] = useState("GET");
  const [path, setPath] = useState("v1/whoami");
  const [body, setBody] = useState("");
  const [result, setResult] = useState<ApiResult | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  const send = async () => {
    setBusy(true);
    setError(null);
    try {
      const r = await callApi(method, path, info.csrfToken, body || undefined);
      setResult(r);
      const code = (r.body as { code?: string } | null)?.code;
      if (r.status === 401 && (code === "SESSION_EXPIRED" || code === "SESSION_REQUIRED")) onSessionEnded();
    } catch {
      setError("The request failed. Is the BFF running?");
    } finally {
      setBusy(false);
    }
  };

  return (
    <section className="card">
      <h2>API tester</h2>
      <p className="muted">
        Requests go to <code>/api/…</code> on this origin. The BFF attaches the access token (refreshing it when
        needed) and forwards to the configured API.
      </p>
      <div className="presets">
        {PRESETS.map((p) => (
          <button
            key={p.label}
            type="button"
            className="secondary"
            onClick={() => {
              setMethod(p.method);
              setPath(p.path);
              setBody(p.body ?? "");
            }}
          >
            {p.label}
          </button>
        ))}
      </div>
      <div className="request">
        <select value={method} onChange={(e) => setMethod(e.target.value)} aria-label="HTTP method">
          {["GET", "POST", "PUT", "PATCH", "DELETE"].map((m) => (
            <option key={m}>{m}</option>
          ))}
        </select>
        <span className="prefix">/api/</span>
        <input value={path} onChange={(e) => setPath(e.target.value)} aria-label="API path" />
        <button type="button" onClick={() => void send()} disabled={busy}>
          {busy ? "Sending…" : "Send"}
        </button>
      </div>
      {method !== "GET" && (
        <textarea value={body} onChange={(e) => setBody(e.target.value)} rows={5} placeholder="JSON body" aria-label="Request body" />
      )}
      {error && <p className="alert error">{error}</p>}
      {result && (
        <div className="response">
          <p>
            <span className={`status s${String(result.status)[0]}`}>{result.status}</span> in {result.durationMs} ms
          </p>
          {Object.keys(result.headers).length > 0 && <ClaimsTable claims={result.headers} />}
          <pre>{typeof result.body === "string" ? result.body : JSON.stringify(result.body, null, 2)}</pre>
        </div>
      )}
    </section>
  );
}

function StatusPanel() {
  const [status, setStatus] = useState<Status | null>(null);
  useEffect(() => {
    fetchStatus().then(setStatus, () => setStatus(null));
  }, []);
  if (!status) return <section className="card"><p className="muted">Loading…</p></section>;
  return (
    <section className="card">
      <h2>Central IAM connection</h2>
      <dl className="facts">
        <dt>Issuer</dt>
        <dd><code>{status.issuer}</code></dd>
        <dt>Discovery</dt>
        <dd>{status.reachable ? <span className="ok">reachable</span> : <span className="bad">unavailable ({status.code})</span>}</dd>
        {status.clientId && (<><dt>Client ID</dt><dd><code>{status.clientId}</code></dd></>)}
        {status.redirectUri && (<><dt>Redirect URI</dt><dd><code>{status.redirectUri}</code></dd></>)}
        {status.postLogoutRedirectUri && (<><dt>Post-logout URI</dt><dd><code>{status.postLogoutRedirectUri}</code></dd></>)}
        {status.backchannelLogoutUri && (<><dt>Back-channel logout URI</dt><dd><code>{status.backchannelLogoutUri}</code></dd></>)}
      </dl>
      {status.endpoints && <ClaimsTable claims={status.endpoints} />}
    </section>
  );
}

function SignedOut({ error }: { error: string | null }) {
  const signedOutPage = window.location.pathname === "/signed-out";
  return (
    <main className="center">
      <section className="card hero">
        <h1>Sample Enterprise App</h1>
        {signedOutPage ? <p className="alert info">You have signed out.</p> : <p>Sign in with your organization account through Central IAM.</p>}
        {error && <p className="alert error">{LOGIN_ERRORS[error] ?? "Sign-in failed. Please try again."} <code>({error})</code></p>}
        <a className="button" href={loginUrl()}>Sign in with Central IAM</a>
        <p className="muted small">Authorization code + PKCE through a backend-for-frontend. No tokens are stored in the browser.</p>
      </section>
      <StatusPanel />
    </main>
  );
}

export function App() {
  const [session, setSession] = useState<SessionResponse | null>(null);
  const [tab, setTab] = useState<Tab>("identity");
  const [loadError, setLoadError] = useState(false);

  const params = new URLSearchParams(window.location.search);
  const rawError = params.get("login_error");
  const loginError = rawError && /^[a-z_]{1,64}$/.test(rawError) ? rawError : null;

  const reload = useCallback(() => {
    fetchSession().then(
      (s) => {
        setSession(s);
        setLoadError(false);
      },
      () => setLoadError(true),
    );
  }, []);

  useEffect(() => {
    reload();
    // Back-channel logout or expiry ends the session server-side: re-check when the tab regains focus.
    const onFocus = () => reload();
    window.addEventListener("focus", onFocus);
    return () => window.removeEventListener("focus", onFocus);
  }, [reload]);

  useEffect(() => {
    // Drop ?login_error from the address bar once read.
    if (rawError) window.history.replaceState(null, "", window.location.pathname);
  }, [rawError]);

  if (loadError) return <main className="center"><p className="alert error">The app backend is not reachable.</p></main>;
  if (!session) return <main className="center"><p className="muted">Loading…</p></main>;
  if (!session.authenticated) return <SignedOut error={loginError} />;

  const user = session.user;
  const displayName = String(user.name ?? user.preferred_username ?? user.email ?? user.sub);
  const acr = typeof user.acr === "string" ? user.acr.replace("urn:central-iam:assurance:", "") : "unknown";

  return (
    <>
      <header className="topbar">
        <span className="brand">Sample Enterprise App</span>
        <span className="who">
          {displayName} <span className="badge">{acr}</span>
          {typeof user.tenant_id === "string" && <span className="muted small"> tenant {user.tenant_id.slice(0, 8)}…</span>}
        </span>
        <form method="post" action="/auth/logout">
          <input type="hidden" name="csrf" value={session.csrfToken} />
          <button type="submit" className="secondary">Sign out</button>
        </form>
      </header>
      <nav className="tabs">
        {(
          [
            ["identity", "Identity"],
            ["token", "Access token"],
            ["api", "API tester"],
            ["status", "Connection"],
          ] as const
        ).map(([id, label]) => (
          <button key={id} type="button" className={tab === id ? "tab active" : "tab"} onClick={() => setTab(id)}>
            {label}
          </button>
        ))}
        <button type="button" className="tab refresh" onClick={reload}>Reload session</button>
      </nav>
      <main className="content">
        {tab === "identity" && <IdentityPanel info={session} />}
        {tab === "token" && <TokenPanel info={session} />}
        {tab === "api" && <ApiPanel info={session} onSessionEnded={reload} />}
        {tab === "status" && <StatusPanel />}
      </main>
    </>
  );
}
