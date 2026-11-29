import { useState } from "react";
import { BarList } from "../dashboard/BarList.tsx";
import { ChartCard } from "../dashboard/ChartCard.tsx";
import { formatCount, formatDate, formatFull, formatMs, formatPercent } from "../dashboard/format.ts";
import { LineChart, type Series } from "../dashboard/LineChart.tsx";
import { SegmentedBar } from "../dashboard/SegmentedBar.tsx";
import { StatTile, type Delta } from "../dashboard/StatTile.tsx";
import { StatusBadge } from "../dashboard/Status.tsx";
import { API_BASE, bucket, GRANT_TYPES, RANGES, type ApiError, type DashboardData, type Filter } from "../data/metrics.ts";
import { useDashboard } from "../data/useDashboard.ts";

const SERIES_COLORS = ["--series-1", "--series-2", "--series-3"];

/** Relative change, e.g. +4.2%. `upIsGood` decides the colour. */
function relative(current: number, previous: number, upIsGood = true): Delta | undefined {
  if (previous === 0) return undefined;
  const change = (current - previous) / previous;
  const direction = Math.abs(change) < 0.0005 ? "flat" : change > 0 ? "up" : "down";
  return { text: `${change >= 0 ? "+" : "−"}${Math.abs(change * 100).toFixed(1)}%`, direction, good: direction === "up" ? upIsGood : !upIsGood };
}

/** Change of a ratio in percentage points, e.g. +0.4 pts. */
function points(current: number, previous: number, upIsGood = true): Delta {
  const change = (current - previous) * 100;
  const direction = Math.abs(change) < 0.05 ? "flat" : change > 0 ? "up" : "down";
  return { text: `${change >= 0 ? "+" : "−"}${Math.abs(change).toFixed(1)} pts`, direction, good: direction === "up" ? upIsGood : !upIsGood };
}

export function Dashboard() {
  const [filter, setFilter] = useState<Filter>({ days: 30, tenant: "all" });
  const [reloadToken, setReloadToken] = useState(0);
  const { data, error, loading } = useDashboard(filter, reloadToken);
  const reload = () => setReloadToken((t) => t + 1);
  const tenants = data?.tenants ?? [];
  const tenantName = (id: string): string => (id === "all" ? "All tenants" : tenants.find((t) => t.id === id)?.name ?? id);

  return (
    <div className="dashboard">
      <div className="dash-heading">
        <div>
          <h1>Platform overview</h1>
          <p className="muted">
            {data ? (
              <>
                {tenantName(data.filter.tenant)} · {formatDate(data.summary.period.from, true)} – {formatDate(data.summary.period.to, true)}
              </>
            ) : (
              "Central IAM platform metrics"
            )}
            <span className="sample-badge">Sample data</span>
          </p>
        </div>
      </div>

      {/* One filter row above everything; every view below is scoped by it. */}
      <div className="filters" role="group" aria-label="Filters">
        <div className="range-presets" role="radiogroup" aria-label="Date range">
          {RANGES.map((r) => (
            <button
              key={r.days}
              type="button"
              role="radio"
              aria-checked={filter.days === r.days}
              className={filter.days === r.days ? "on" : ""}
              onClick={() => setFilter((f) => ({ ...f, days: r.days }))}
            >
              <span className="range-long">{r.label}</span>
              <span className="range-short">{r.label.replace("Last ", "")}</span>
            </button>
          ))}
        </div>
        <label className="select">
          <span className="muted">Tenant</span>
          <select value={filter.tenant} onChange={(e) => setFilter((f) => ({ ...f, tenant: e.target.value }))}>
            <option value="all">All tenants</option>
            {tenants.map((t) => (
              <option key={t.id} value={t.id}>{t.name}</option>
            ))}
          </select>
        </label>
        <div className="refresh">
          {data && <span className="muted small">Updated {data.fetchedAt.toLocaleTimeString()}</span>}
          <button type="button" className="secondary small-button" onClick={reload} disabled={loading} aria-label="Refresh data">
            <span aria-hidden="true" className={loading ? "spin" : ""}>↻</span> {loading ? "Loading" : "Refresh"}
          </button>
        </div>
      </div>

      {error && <ErrorNotice error={error} hasData={data !== null} onRetry={reload} />}
      {data ? (
        <DashboardBody data={data} busy={loading} tenantName={tenantName} />
      ) : (
        !error && (
          <section className="card loading-card" aria-busy="true">
            <p className="muted">Loading platform metrics…</p>
          </section>
        )
      )}
    </div>
  );
}

function ErrorNotice({ error, hasData, onRetry }: { error: ApiError; hasData: boolean; onRetry: () => void }) {
  return (
    <div className={hasData ? "notice warning" : "card notice-card"} role="alert">
      <div>
        <strong>{hasData ? "Couldn't refresh. Showing the last data loaded." : "Couldn't load platform metrics."}</strong>
        <p className="muted small">{error.userMessage}</p>
      </div>
      <button type="button" onClick={onRetry}>Try again</button>
    </div>
  );
}

function DashboardBody({ data, busy, tenantName }: { data: DashboardData; busy: boolean; tenantName: (id: string) => string }) {
  const { filter, summary, daily } = data;
  const { current: cur, previous: prev } = summary;
  const days = daily.points;
  const period = `prior ${filter.days}d`;
  const dates = days.map((d) => d.date);
  const tenantLabel = tenantName(filter.tenant);

  const tokenSeries: Series[] = GRANT_TYPES.map((g, i) => ({
    id: g.id,
    label: g.label,
    color: SERIES_COLORS[i] ?? "--series-1",
    values: days.map((d) => d.tokens[g.id]),
  }));
  const signInSeries: Series[] = [{ id: "signins", label: "Sign-ins", color: "--series-1", values: days.map((d) => d.signIns) }];
  const attention = data.credentials.filter((c) => c.status !== "good");

  return (
    <div className={busy ? "dashboard-body refreshing" : "dashboard-body"} aria-busy={busy}>
      <div className="stats-grid">
        <StatTile
          hero
          label="Sign-ins"
          value={formatCount(cur.signIns)}
          delta={relative(cur.signIns, prev.signIns)}
          period={period}
          trend={bucket(days.map((d) => d.signIns))}
          detail={`${formatFull(cur.success)} succeeded · ${formatFull(cur.failed)} failed`}
        />
        <StatTile label="Sign-in success rate" value={formatPercent(cur.successRate)} delta={points(cur.successRate, prev.successRate)} period={period} trend={bucket(days.map((d) => d.successRate))} />
        <StatTile label="Peak daily active users" value={formatCount(cur.peakActiveUsers)} delta={relative(cur.peakActiveUsers, prev.peakActiveUsers)} period={period} trend={bucket(days.map((d) => d.activeUsers))} />
        <StatTile label="MFA sign-ins" value={formatPercent(cur.mfaShare)} delta={points(cur.mfaShare, prev.mfaShare)} period={period} trend={bucket(days.map((d) => d.mfaShare))} />
        <StatTile label="Tokens issued" value={formatCount(cur.tokens)} delta={relative(cur.tokens, prev.tokens)} period={period} trend={bucket(days.map((d) => d.tokens.authorization_code + d.tokens.refresh_token + d.tokens.client_credentials))} />
        <StatTile label="Token endpoint p95" value={formatMs(cur.tokenP95Ms)} delta={relative(cur.tokenP95Ms, prev.tokenP95Ms, false)} period={period} trend={bucket(days.map((d) => d.tokenP95Ms))} />
      </div>

      <div className="grid-2">
        <ChartCard
          title="Sign-ins per day"
          subtitle="Successful and failed sign-ins combined"
          table={{ columns: ["Date", "Sign-ins", "Failed", "Success rate"], rows: days.map((d) => [formatDate(d.date, true), formatFull(d.signIns), formatFull(d.failed), formatPercent(d.successRate)]) }}
        >
          <LineChart dates={dates} series={signInSeries} area ariaLabel={`Sign-ins per day, ${tenantLabel}`} />
        </ChartCard>
        <ChartCard
          title="Tokens issued by grant type"
          subtitle="Access tokens per day"
          legend={tokenSeries.map((s) => ({ label: s.label, color: s.color, kind: "line" }))}
          table={{ columns: ["Date", ...GRANT_TYPES.map((g) => g.label)], rows: days.map((d) => [formatDate(d.date, true), ...GRANT_TYPES.map((g) => formatFull(d.tokens[g.id]))]) }}
        >
          <LineChart dates={dates} series={tokenSeries} ariaLabel={`Tokens issued per day by grant type, ${tenantLabel}`} formatValue={formatCount} />
        </ChartCard>
      </div>

      <div className="grid-3">
        <ChartCard
          title="Failed sign-ins by reason"
          subtitle={`${formatFull(cur.failed)} failures`}
          table={{ columns: ["Reason", "Failures", "Share"], rows: summary.failuresByReason.map((f) => [f.label, formatFull(f.value), formatPercent(f.value / Math.max(1, cur.failed))]) }}
        >
          <BarList items={summary.failuresByReason} unit="failures" ariaLabel="Failed sign-ins by reason" />
        </ChartCard>
        {filter.tenant === "all" ? (
          <ChartCard
            title="Sign-ins by tenant"
            subtitle={`${data.tenants.length} tenants`}
            table={{ columns: ["Tenant", "Sign-ins", "Share"], rows: summary.signInsByTenant.map((t) => [t.label, formatFull(t.value), formatPercent(t.value / Math.max(1, cur.signIns))]) }}
          >
            <BarList items={summary.signInsByTenant} unit="sign-ins" ariaLabel="Sign-ins by tenant" />
          </ChartCard>
        ) : (
          <ChartCard
            title="Daily active users"
            subtitle={`Peak ${formatFull(cur.peakActiveUsers)}`}
            table={{ columns: ["Date", "Active users"], rows: days.map((d) => [formatDate(d.date, true), formatFull(d.activeUsers)]) }}
          >
            <LineChart dates={dates} series={[{ id: "dau", label: "Active users", color: "--series-1", values: days.map((d) => d.activeUsers) }]} height={200} area ariaLabel={`Daily active users, ${tenantLabel}`} />
          </ChartCard>
        )}
        <ChartCard
          title="Authentication assurance"
          subtitle="Share of successful sign-ins"
          table={{ columns: ["Assurance", "Sign-ins", "Share"], rows: [["MFA", formatFull(summary.assurance.mfa), formatPercent(cur.mfaShare)], ["Password only", formatFull(summary.assurance.password), formatPercent(1 - cur.mfaShare)]] }}
        >
          <SegmentedBar
            ariaLabel="Authentication assurance"
            segments={[
              { id: "mfa", label: "MFA", value: summary.assurance.mfa, color: "--series-1" },
              { id: "pwd", label: "Password only", value: summary.assurance.password, color: "--series-2" },
            ]}
          />
          <p className="muted small note">Tenants can require MFA in their tenant policy.</p>
        </ChartCard>
      </div>

      <div className="grid-2">
        <section className="card">
          <h2>Service health</h2>
          <p className="muted subtitle">Current status · p95 latency · 30-day uptime</p>
          <div className="table-scroll">
          <table className="data-table health">
            <thead>
              <tr><th scope="col">Service</th><th scope="col">Status</th><th scope="col" className="num">p95</th><th scope="col" className="num">Uptime</th></tr>
            </thead>
            <tbody>
              {data.services.map((s) => (
                <tr key={s.name}>
                  <th scope="row">{s.name}<span className="muted component">{s.component}</span></th>
                  <td><StatusBadge level={s.status} /></td>
                  <td className="num">{formatMs(s.latencyP95Ms)}</td>
                  <td className="num">{s.uptime30d.toFixed(2)}%</td>
                </tr>
              ))}
            </tbody>
          </table>
          </div>
        </section>
        <section className="card">
          <h2>Credentials needing attention</h2>
          <p className="muted subtitle">Customer-owned Entra app secrets (held in Vault)</p>
          {attention.length === 0 ? (
            <p className="empty"><StatusBadge level="good" label="No action needed" /></p>
          ) : (
            <ul className="attention">
              {attention.map((c) => (
                <li key={c.tenant}>
                  <div>
                    <strong>{c.provider}</strong>
                    <span className="muted">{data.tenants.find((t) => t.id === c.tenant)?.name} · expires {formatDate(c.expiresAt.slice(0, 10), true)}</span>
                  </div>
                  <StatusBadge level={c.status} label={c.label} />
                </li>
              ))}
            </ul>
          )}
          <p className="muted small note">Rotate in the client's Entra app, update Vault, then delete the old secret.</p>
        </section>
      </div>

      <p className="muted small footer-note">
        From the Platform Insights API ({API_BASE}) · sample data generated {new Date(data.health.dataGeneratedAt).toUTCString()}
      </p>
    </div>
  );
}
