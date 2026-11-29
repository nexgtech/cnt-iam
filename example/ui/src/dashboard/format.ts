const full = new Intl.NumberFormat("en-US");
const compact = new Intl.NumberFormat("en-US", { notation: "compact", maximumFractionDigits: 1 });

/** Full under 10,000 (1,284), compact above (12.9K, 4.2M). */
export function formatCount(n: number): string {
  return Math.abs(n) < 10_000 ? full.format(Math.round(n)) : compact.format(n);
}

export function formatFull(n: number): string {
  return full.format(Math.round(n));
}

export function formatPercent(ratio: number, digits = 1): string {
  return `${(ratio * 100).toFixed(digits)}%`;
}

export function formatMs(ms: number): string {
  return `${Math.round(ms)} ms`;
}

const shortDate = new Intl.DateTimeFormat("en-US", { month: "short", day: "numeric", timeZone: "UTC" });
const longDate = new Intl.DateTimeFormat("en-US", { weekday: "short", month: "short", day: "numeric", year: "numeric", timeZone: "UTC" });

export function formatDate(iso: string, long = false): string {
  const d = new Date(`${iso}T00:00:00Z`);
  return (long ? longDate : shortDate).format(d);
}

/** Clean axis ticks: a "nice" max and 4–5 evenly spaced steps from zero. */
export function niceTicks(max: number, target = 4): number[] {
  if (max <= 0) return [0, 1];
  const rough = max / target;
  const pow = 10 ** Math.floor(Math.log10(rough));
  const step = [1, 2, 2.5, 5, 10].map((m) => m * pow).find((s) => s >= rough) ?? pow * 10;
  const ticks: number[] = [];
  for (let v = 0; v <= max + step * 0.999; v += step) ticks.push(v);
  return ticks;
}

/** Compact axis labels, one style per axis: full if the axis stays under 10,000. */
export function axisFormatter(maxTick: number): (n: number) => string {
  return maxTick < 10_000 ? (n) => full.format(n) : (n) => compact.format(n);
}
