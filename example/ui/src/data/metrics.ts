// Platform metrics from the static JSON in this folder. Every view on the
// dashboard is derived here from one filter (range + tenant), so all numbers agree.

import raw from "./platform-metrics.json";

export type StatusLevel = "good" | "warning" | "serious" | "critical";

export interface DailyRow {
  date: string;
  tenant: string;
  signInSuccess: number;
  signInFailed: number;
  failures: Record<string, number>;
  tokens: Record<GrantType, number>;
  activeUsers: number;
  assurance: { mfa: number; password: number };
  tokenP95Ms: number;
}

export interface Tenant {
  id: string;
  name: string;
  users: number;
}

export interface Service {
  name: string;
  component: string;
  status: StatusLevel;
  latencyP95Ms: number;
  uptime30d: number;
}

export interface Credential {
  tenant: string;
  provider: string;
  status: StatusLevel;
  label: string;
  expiresAt: string;
}

export interface MetricsFile {
  generatedAt: string;
  environment: string;
  tenants: Tenant[];
  daily: DailyRow[];
  services: Service[];
  credentials: Credential[];
}

export const METRICS = raw as MetricsFile;

export type GrantType = "authorization_code" | "refresh_token" | "client_credentials";
export const GRANT_TYPES: { id: GrantType; label: string }[] = [
  { id: "refresh_token", label: "Refresh token" },
  { id: "authorization_code", label: "Authorization code" },
  { id: "client_credentials", label: "Client credentials" },
];

export const FAILURE_LABELS: Record<string, string> = {
  invalid_grant: "Invalid or expired code",
  session_expired: "Session expired",
  mfa_required: "MFA not completed",
  access_denied: "Not assigned to app",
  invalid_client: "Invalid client credential",
};

export const RANGES = [
  { days: 7, label: "Last 7 days" },
  { days: 30, label: "Last 30 days" },
  { days: 90, label: "Last 90 days" },
] as const;
export type RangeDays = (typeof RANGES)[number]["days"];

export interface Filter {
  days: RangeDays;
  tenant: string; // "all" or a tenant id
}

export interface Totals {
  signIns: number;
  success: number;
  failed: number;
  successRate: number;
  peakActiveUsers: number;
  mfaShare: number;
  tokens: number;
  tokenP95Ms: number;
}

export interface DayPoint {
  date: string;
  signIns: number;
  failed: number;
  tokens: Record<GrantType, number>;
  activeUsers: number;
  successRate: number;
  tokenP95Ms: number;
  mfaShare: number;
}

export interface DashboardData {
  filter: Filter;
  from: string;
  to: string;
  current: Totals;
  previous: Totals;
  days: DayPoint[];
  failuresByReason: { id: string; label: string; value: number }[];
  signInsByTenant: { id: string; label: string; value: number }[];
  assurance: { mfa: number; password: number };
}

const ALL_DATES = [...new Set(METRICS.daily.map((r) => r.date))].sort();

function byDay(rows: DailyRow[]): DayPoint[] {
  const map = new Map<string, DailyRow[]>();
  for (const r of rows) map.set(r.date, [...(map.get(r.date) ?? []), r]);
  return [...map.entries()]
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([date, rs]) => {
      const success = sum(rs, (r) => r.signInSuccess);
      const failed = sum(rs, (r) => r.signInFailed);
      const mfa = sum(rs, (r) => r.assurance.mfa);
      return {
        date,
        signIns: success + failed,
        failed,
        tokens: {
          authorization_code: sum(rs, (r) => r.tokens.authorization_code),
          refresh_token: sum(rs, (r) => r.tokens.refresh_token),
          client_credentials: sum(rs, (r) => r.tokens.client_credentials),
        },
        activeUsers: sum(rs, (r) => r.activeUsers),
        successRate: success / Math.max(1, success + failed),
        // Weighted by sign-ins so a quiet tenant doesn't skew the platform figure.
        tokenP95Ms: sum(rs, (r) => r.tokenP95Ms * (r.signInSuccess + r.signInFailed)) / Math.max(1, success + failed),
        mfaShare: mfa / Math.max(1, success),
      };
    });
}

function sum<T>(items: T[], f: (t: T) => number): number {
  let total = 0;
  for (const item of items) total += f(item);
  return total;
}

function totals(rows: DailyRow[]): Totals {
  const days = byDay(rows);
  const success = sum(rows, (r) => r.signInSuccess);
  const failed = sum(rows, (r) => r.signInFailed);
  const mfa = sum(rows, (r) => r.assurance.mfa);
  const signIns = success + failed;
  return {
    signIns,
    success,
    failed,
    successRate: success / Math.max(1, signIns),
    peakActiveUsers: Math.max(0, ...days.map((d) => d.activeUsers)),
    mfaShare: mfa / Math.max(1, success),
    tokens: sum(rows, (r) => r.tokens.authorization_code + r.tokens.refresh_token + r.tokens.client_credentials),
    tokenP95Ms: sum(rows, (r) => r.tokenP95Ms * (r.signInSuccess + r.signInFailed)) / Math.max(1, signIns),
  };
}

export function buildDashboard(filter: Filter): DashboardData {
  const end = ALL_DATES.length;
  const currentDates = new Set(ALL_DATES.slice(Math.max(0, end - filter.days)));
  const previousDates = new Set(ALL_DATES.slice(Math.max(0, end - 2 * filter.days), end - filter.days));
  const scoped = METRICS.daily.filter((r) => filter.tenant === "all" || r.tenant === filter.tenant);
  const current = scoped.filter((r) => currentDates.has(r.date));
  const previous = scoped.filter((r) => previousDates.has(r.date));

  const failures = new Map<string, number>();
  for (const r of current) for (const [k, v] of Object.entries(r.failures)) failures.set(k, (failures.get(k) ?? 0) + v);

  const tenantNames = new Map(METRICS.tenants.map((t) => [t.id, t.name]));
  const byTenant = new Map<string, number>();
  for (const r of current) byTenant.set(r.tenant, (byTenant.get(r.tenant) ?? 0) + r.signInSuccess + r.signInFailed);

  const dates = [...currentDates];
  return {
    filter,
    from: dates[0] ?? "",
    to: dates[dates.length - 1] ?? "",
    current: totals(current),
    previous: totals(previous),
    days: byDay(current),
    failuresByReason: [...failures.entries()]
      .map(([id, value]) => ({ id, label: FAILURE_LABELS[id] ?? id, value }))
      .sort((a, b) => b.value - a.value),
    signInsByTenant: [...byTenant.entries()]
      .map(([id, value]) => ({ id, label: tenantNames.get(id) ?? id, value }))
      .sort((a, b) => b.value - a.value),
    assurance: {
      mfa: sum(current, (r) => r.assurance.mfa),
      password: sum(current, (r) => r.assurance.password),
    },
  };
}

/** Splits a series into `count` consecutive buckets and averages each (for 12-point sparklines). */
export function bucket(values: number[], count = 12): number[] {
  if (values.length <= count) return values;
  const out: number[] = [];
  for (let i = 0; i < count; i++) {
    const slice = values.slice(Math.floor((i * values.length) / count), Math.floor(((i + 1) * values.length) / count));
    out.push(slice.reduce((a, b) => a + b, 0) / Math.max(1, slice.length));
  }
  return out;
}
