// Platform metrics from the Platform Insights API (example/api).
//
// The browser calls `${API_BASE}/v1/...` on its own origin. In development and
// `vite preview` the Vite proxy forwards /insight-api to the API (see
// vite.config.ts), so there is no CORS and no API host in the bundle.
// A deployment can point VITE_INSIGHT_API_BASE at another path or origin.

export const API_BASE = (import.meta.env.VITE_INSIGHT_API_BASE ?? "/insight-api").replace(/\/+$/, "");

export type StatusLevel = "good" | "warning" | "serious" | "critical";
export type GrantType = "authorization_code" | "refresh_token" | "client_credentials";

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

export interface Period {
  from: string;
  to: string;
}

export interface LabelledValue {
  id: string;
  label: string;
  value: number;
}

export interface Summary {
  tenant: string;
  days: number;
  period: Period;
  previousPeriod: Period;
  current: Totals;
  previous: Totals;
  failuresByReason: LabelledValue[];
  signInsByTenant: LabelledValue[];
  assurance: { mfa: number; password: number };
}

export interface DayPoint {
  date: string;
  signIns: number;
  failed: number;
  successRate: number;
  tokens: Record<GrantType, number>;
  activeUsers: number;
  mfaShare: number;
  tokenP95Ms: number;
}

export interface DailySeries {
  tenant: string;
  days: number;
  period: Period;
  points: DayPoint[];
}

export interface Health {
  status: "ok";
  dataGeneratedAt: string;
}

export const GRANT_TYPES: { id: GrantType; label: string }[] = [
  { id: "refresh_token", label: "Refresh token" },
  { id: "authorization_code", label: "Authorization code" },
  { id: "client_credentials", label: "Client credentials" },
];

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

/** Everything one dashboard view needs, fetched together so all numbers agree. */
export interface DashboardData {
  filter: Filter;
  tenants: Tenant[];
  health: Health;
  summary: Summary;
  daily: DailySeries;
  services: Service[];
  credentials: Credential[];
  fetchedAt: Date;
}

/** A failed API call. `code` is the API's stable problem code, or a client-side one. */
export class ApiError extends Error {
  readonly status: number;
  readonly code: string;

  constructor(status: number, code: string) {
    super(code);
    this.status = status;
    this.code = code;
  }

  /** A message for people. Never includes response bodies. */
  get userMessage(): string {
    if (this.code === "API_UNREACHABLE") {
      return "The Platform Insights API isn't reachable. Start it with `uv run uvicorn insight_api.main:create_app --factory --port 8100` in example/api.";
    }
    if (this.code === "TENANT_NOT_FOUND") return "That tenant no longer exists.";
    return `The API returned an error (${this.code}).`;
  }
}

async function getJson<T>(path: string, signal: AbortSignal): Promise<T> {
  let res: Response;
  try {
    res = await fetch(`${API_BASE}${path}`, { signal, headers: { accept: "application/json" } });
  } catch (err) {
    if (signal.aborted) throw err;
    throw new ApiError(0, "API_UNREACHABLE");
  }
  const type = res.headers.get("content-type") ?? "";
  if (!res.ok) {
    // The dev proxy answers 5xx with no JSON body when the API is down.
    if (!type.includes("json")) throw new ApiError(res.status, res.status >= 500 ? "API_UNREACHABLE" : "HTTP_ERROR");
    const body = (await res.json().catch(() => ({}))) as { code?: unknown };
    const code = typeof body.code === "string" && /^[A-Z_]{1,64}$/.test(body.code) ? body.code : "HTTP_ERROR";
    throw new ApiError(res.status, code);
  }
  if (!type.includes("json")) throw new ApiError(res.status, "INVALID_RESPONSE");
  return (await res.json()) as T;
}

export async function loadDashboard(filter: Filter, signal: AbortSignal): Promise<DashboardData> {
  const query = `days=${filter.days}&tenant=${encodeURIComponent(filter.tenant)}`;
  const [tenants, health, summary, daily, services, credentials] = await Promise.all([
    getJson<Tenant[]>("/v1/tenants", signal),
    getJson<Health>("/health", signal),
    getJson<Summary>(`/v1/metrics/summary?${query}`, signal),
    getJson<DailySeries>(`/v1/metrics/daily?${query}`, signal),
    getJson<Service[]>("/v1/services", signal),
    getJson<Credential[]>(`/v1/credentials?tenant=${encodeURIComponent(filter.tenant)}`, signal),
  ]);
  return { filter, tenants, health, summary, daily, services, credentials, fetchedAt: new Date() };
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
