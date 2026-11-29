import { useState } from "react";
import { formatCount, formatFull, formatPercent } from "./format.ts";

export interface BarItem {
  id: string;
  label: string;
  value: number;
}

/** Horizontal bars, one series: 20px thick, 4px rounded data end, value at the tip. */
export function BarList({ items, unit, ariaLabel }: { items: BarItem[]; unit: string; ariaLabel: string }) {
  const [active, setActive] = useState<string | null>(null);
  const max = Math.max(1, ...items.map((i) => i.value));
  const total = items.reduce((a, b) => a + b.value, 0);
  return (
    <ul className="bar-list" aria-label={ariaLabel}>
      {items.map((item) => (
        <li key={item.id}>
          <span className="bar-label">{item.label}</span>
          <span className="bar-track">
            <span
              className={active === item.id ? "bar active" : "bar"}
              style={{ width: `${(item.value / max) * 100}%` }}
              tabIndex={0}
              aria-label={`${item.label}: ${formatFull(item.value)} ${unit}`}
              onPointerEnter={() => setActive(item.id)}
              onPointerLeave={() => setActive(null)}
              onFocus={() => setActive(item.id)}
              onBlur={() => setActive(null)}
            />
            <span className="bar-value">{formatCount(item.value)}</span>
            {active === item.id && (
              <span className="tooltip bar-tooltip" role="status">
                <strong>{formatFull(item.value)}</strong> <span className="muted">{unit}</span>
                <span className="muted"> · {formatPercent(item.value / Math.max(1, total))} of total</span>
              </span>
            )}
          </span>
        </li>
      ))}
    </ul>
  );
}
