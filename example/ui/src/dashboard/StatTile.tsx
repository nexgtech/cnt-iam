import { Sparkline } from "./Sparkline.tsx";

export interface Delta {
  /** Signed change vs the previous period, already formatted (e.g. "+4.2%", "−0.3 pts"). */
  text: string;
  direction: "up" | "down" | "flat";
  /** Whether this direction is good for this metric. */
  good: boolean;
}

interface StatTileProps {
  label: string;
  value: string;
  delta?: Delta;
  period: string;
  trend?: number[];
  hero?: boolean;
  detail?: string;
}

export function DeltaText({ delta, period }: { delta: Delta; period: string }) {
  const arrow = delta.direction === "up" ? "▲" : delta.direction === "down" ? "▼" : "■";
  const tone = delta.direction === "flat" ? "flat" : delta.good ? "good" : "bad";
  return (
    <span className={`delta ${tone}`}>
      <span aria-hidden="true">{arrow}</span> {delta.text}
      <span className="muted"> vs {period}</span>
    </span>
  );
}

export function StatTile({ label, value, delta, period, trend, hero = false, detail }: StatTileProps) {
  return (
    <section className={hero ? "card stat hero-stat" : "card stat"}>
      <h3 className="stat-label">{label}</h3>
      <div className="stat-row">
        <span className={hero ? "hero-value" : "stat-value"}>{value}</span>
        {trend && <Sparkline values={trend} width={hero ? 160 : 96} height={hero ? 44 : 28} />}
      </div>
      {delta && <DeltaText delta={delta} period={period} />}
      {detail && <p className="stat-detail muted">{detail}</p>}
    </section>
  );
}
