import { useState } from "react";
import { formatFull, formatPercent } from "./format.ts";

export interface Segment {
  id: string;
  label: string;
  value: number;
  color: string; // CSS custom property
}

/** Tall segmented bar: one whole split into parts, share printed inside when it fits. */
export function SegmentedBar({ segments, ariaLabel }: { segments: Segment[]; ariaLabel: string }) {
  const [active, setActive] = useState<string | null>(null);
  const total = segments.reduce((a, b) => a + b.value, 0) || 1;
  const visible = segments.filter((s) => s.value > 0);
  return (
    <div className="segmented">
      <div
        className="segmented-bar"
        role="img"
        aria-label={`${ariaLabel}: ${visible.map((s) => `${s.label} ${formatPercent(s.value / total)}`).join(", ")}`}
      >
        {visible.map((s) => {
          const share = s.value / total;
          return (
            <div
              key={s.id}
              className={active === s.id ? "segment active" : "segment"}
              style={{ flexGrow: s.value, background: `var(${s.color})` }}
              tabIndex={0}
              aria-label={`${s.label}: ${formatFull(s.value)} (${formatPercent(share)})`}
              onPointerEnter={() => setActive(s.id)}
              onPointerLeave={() => setActive(null)}
              onFocus={() => setActive(s.id)}
              onBlur={() => setActive(null)}
            >
              {/* A block narrower than ~12% can't hold its label; hover and the table keep it. */}
              {share >= 0.12 && <span className="segment-label">{formatPercent(share, 0)}</span>}
              {active === s.id && (
                <span className="tooltip segment-tooltip" role="status">
                  <strong>{formatFull(s.value)}</strong> <span className="muted">{s.label} · {formatPercent(share)}</span>
                </span>
              )}
            </div>
          );
        })}
      </div>
      <ul className="legend">
        {visible.map((s) => (
          <li key={s.id}>
            <span className="swatch" style={{ background: `var(${s.color})` }} />
            {s.label}
          </li>
        ))}
      </ul>
    </div>
  );
}
