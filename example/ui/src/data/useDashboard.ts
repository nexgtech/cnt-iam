import { useEffect, useState } from "react";
import { ApiError, loadDashboard, type DashboardData, type Filter } from "./metrics.ts";

interface Result {
  key: string;
  data?: DashboardData;
  error?: ApiError;
}

export interface DashboardState {
  /** The latest data that loaded. Kept while a new filter loads, so the view never blanks. */
  data: DashboardData | null;
  /** The last request failed (data, if any, is from an earlier request). */
  error: ApiError | null;
  loading: boolean;
}

/**
 * Loads the dashboard for a filter. A filter change or reload aborts the
 * request in flight, so a slow old response can never overwrite a newer one.
 */
export function useDashboard(filter: Filter, reloadToken: number): DashboardState {
  const key = `${filter.days}|${filter.tenant}|${reloadToken}`;
  const [result, setResult] = useState<Result | null>(null);
  const [lastData, setLastData] = useState<DashboardData | null>(null);

  useEffect(() => {
    const controller = new AbortController();
    // Start on the next tick. React StrictMode (dev only) mounts, unmounts and
    // remounts every component; the throwaway mount's cleanup clears this timer
    // before any request is sent, so DevTools shows no cancelled requests.
    const timer = window.setTimeout(() => {
      loadDashboard({ days: filter.days, tenant: filter.tenant }, controller.signal).then(
        (data) => {
          setLastData(data);
          setResult({ key, data });
        },
        (err: unknown) => {
          if (controller.signal.aborted) return;
          setResult({ key, error: err instanceof ApiError ? err : new ApiError(0, "UNEXPECTED_ERROR") });
        },
      );
    }, 0);
    return () => {
      window.clearTimeout(timer);
      controller.abort();
    };
  }, [key, filter.days, filter.tenant]);

  const settled = result?.key === key;
  return {
    data: lastData,
    error: settled ? (result.error ?? null) : null,
    loading: !settled,
  };
}
