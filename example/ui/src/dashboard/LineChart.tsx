import { useState, type KeyboardEvent, type PointerEvent } from "react";
import { axisFormatter, formatDate, formatFull, niceTicks } from "./format.ts";
import { useWidth } from "./useWidth.ts";

export interface Series {
  id: string;
  label: string;
  /** CSS custom property holding the series colour, e.g. "--series-1". */
  color: string;
  values: number[];
}

interface LineChartProps {
  dates: string[];
  series: Series[];
  height?: number;
  /** Fill the single series with a 10% wash. */
  area?: boolean;
  formatValue?: (n: number) => string;
  ariaLabel: string;
}

const MARGIN = { top: 12, right: 16, bottom: 28, left: 52 };
const LABEL_GAP = 16;

export function LineChart({ dates, series, height = 260, area = false, formatValue = formatFull, ariaLabel }: LineChartProps) {
  const [ref, width] = useWidth<HTMLDivElement>();
  const [active, setActive] = useState<number | null>(null);

  const max = Math.max(0, ...series.flatMap((s) => s.values));
  const ticks = niceTicks(max);
  const top = ticks[ticks.length - 1] ?? 1;
  const tickLabel = axisFormatter(top);

  // Direct end labels only when the series separate at the right edge (and ≤ 4 series).
  // A single series labels only its end value; its name is in the card title.
  // On narrow charts, named end labels would squeeze the plot: the legend and tooltip carry names.
  const endLabelWidth = series.length === 1 ? 56 : series.length <= 4 && width >= 520 ? 132 : 0;
  const plotW = Math.max(0, width - MARGIN.left - MARGIN.right - endLabelWidth);
  const plotH = height - MARGIN.top - MARGIN.bottom;
  const n = dates.length;
  const x = (i: number): number => MARGIN.left + (n <= 1 ? plotW / 2 : (i / (n - 1)) * plotW);
  const y = (v: number): number => MARGIN.top + plotH - (v / top) * plotH;

  const ends = series.map((s) => ({ s, y: y(s.values[n - 1] ?? 0) })).sort((a, b) => a.y - b.y);
  const labelsFit = endLabelWidth > 0 && ends.every((e, i) => i === 0 || e.y - (ends[i - 1]?.y ?? 0) >= LABEL_GAP);

  const xTickCount = Math.max(2, Math.min(7, Math.floor(plotW / 90)));
  const showMiddleTicks = plotW >= 160;
  const xTicks = n <= 1 ? [0] : [...new Set(Array.from({ length: xTickCount }, (_, i) => Math.round((i * (n - 1)) / (xTickCount - 1))))]
  const visibleXTicks = showMiddleTicks ? xTicks : xTicks.filter((i) => i === 0 || i === n - 1);

  const path = (values: number[]): string => values.map((v, i) => `${i === 0 ? "M" : "L"}${x(i).toFixed(1)},${y(v).toFixed(1)}`).join("");

  const onPointerMove = (e: PointerEvent<SVGSVGElement>) => {
    const rect = e.currentTarget.getBoundingClientRect();
    const px = e.clientX - rect.left;
    if (n === 0 || plotW === 0) return;
    const i = Math.round(((px - MARGIN.left) / plotW) * (n - 1));
    setActive(Math.min(n - 1, Math.max(0, i)));
  };
  const onKeyDown = (e: KeyboardEvent<SVGSVGElement>) => {
    if (e.key === "ArrowRight" || e.key === "ArrowLeft") {
      e.preventDefault();
      const delta = e.key === "ArrowRight" ? 1 : -1;
      setActive((i) => Math.min(n - 1, Math.max(0, (i ?? (delta > 0 ? -1 : n)) + delta)));
    } else if (e.key === "Escape") setActive(null);
  };

  const tooltipLeft = active === null ? 0 : x(active);
  const flip = tooltipLeft > width * 0.6;

  return (
    <div className="chart" ref={ref} style={{ height }}>
      {width > 0 && (
        <svg
          width={width}
          height={height}
          role="img"
          aria-label={ariaLabel}
          tabIndex={0}
          onPointerMove={onPointerMove}
          onPointerLeave={() => setActive(null)}
          onFocus={() => setActive((i) => i ?? n - 1)}
          onBlur={() => setActive(null)}
          onKeyDown={onKeyDown}
        >
          {ticks.map((t) => (
            <g key={t}>
              <line className={t === 0 ? "baseline" : "grid"} x1={MARGIN.left} x2={MARGIN.left + plotW} y1={y(t)} y2={y(t)} />
              <text className="tick" x={MARGIN.left - 8} y={y(t)} dy="0.32em" textAnchor="end">
                {tickLabel(t)}
              </text>
            </g>
          ))}
          {visibleXTicks.map((i) => (
            <text key={i} className="tick" x={x(i)} y={height - 8} textAnchor={i === 0 ? "start" : i === n - 1 ? "end" : "middle"}>
              {formatDate(dates[i] ?? "")}
            </text>
          ))}
          {area && series[0] && (
            <path
              d={`${path(series[0].values)}L${x(n - 1)},${y(0)}L${x(0)},${y(0)}Z`}
              style={{ fill: `var(${series[0].color})` }}
              className="area"
            />
          )}
          {series.map((s) => (
            <path key={s.id} d={path(s.values)} className="line" style={{ stroke: `var(${s.color})` }} />
          ))}
          {/* End markers with a surface ring. */}
          {series.map((s) => (
            <circle key={s.id} className="dot" cx={x(n - 1)} cy={y(s.values[n - 1] ?? 0)} r={4} style={{ fill: `var(${s.color})` }} />
          ))}
          {labelsFit &&
            ends.map(({ s, y: ly }) => (
              <g key={s.id} transform={`translate(${x(n - 1) + 10},${ly})`}>
                <text className="end-label" dy="0.32em">
                  <tspan className="end-value">{formatValue(s.values[n - 1] ?? 0)}</tspan>
                  {series.length > 1 && <tspan dx="6">{s.label}</tspan>}
                </text>
              </g>
            ))}
          {active !== null && (
            <g>
              <line className="crosshair" x1={x(active)} x2={x(active)} y1={MARGIN.top} y2={MARGIN.top + plotH} />
              {series.map((s) => (
                <circle key={s.id} className="dot" cx={x(active)} cy={y(s.values[active] ?? 0)} r={4} style={{ fill: `var(${s.color})` }} />
              ))}
            </g>
          )}
        </svg>
      )}
      {active !== null && (
        <div
          className="tooltip"
          role="status"
          style={{ left: tooltipLeft, top: MARGIN.top, transform: flip ? "translateX(calc(-100% - 12px))" : "translateX(12px)" }}
        >
          <div className="tooltip-title">{formatDate(dates[active] ?? "", true)}</div>
          {series.map((s) => (
            <div key={s.id} className="tooltip-row">
              <span className="line-key" style={{ background: `var(${s.color})` }} />
              <strong>{formatValue(s.values[active] ?? 0)}</strong>
              <span className="muted">{s.label}</span>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
