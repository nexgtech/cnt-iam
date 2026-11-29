import { useId, useState, type ReactNode } from "react";

export interface LegendItem {
  label: string;
  color: string;
  kind: "line" | "rect";
}

interface ChartCardProps {
  title: string;
  subtitle?: string;
  legend?: LegendItem[];
  table: { columns: string[]; rows: (string | number)[][] };
  children: ReactNode;
  className?: string;
}

/** A chart with its title, legend and a table view of the same numbers. */
export function ChartCard({ title, subtitle, legend, table, children, className }: ChartCardProps) {
  const [view, setView] = useState<"chart" | "table">("chart");
  const id = useId();
  return (
    <section className={`card chart-card ${className ?? ""}`} aria-labelledby={id}>
      <header className="chart-header">
        <div>
          <h2 id={id}>{title}</h2>
          {subtitle && <p className="muted subtitle">{subtitle}</p>}
        </div>
        <div className="view-toggle" role="group" aria-label={`${title} view`}>
          {(["chart", "table"] as const).map((v) => (
            <button key={v} type="button" aria-pressed={view === v} className={view === v ? "on" : ""} onClick={() => setView(v)}>
              {v === "chart" ? "Chart" : "Table"}
            </button>
          ))}
        </div>
      </header>
      {legend && legend.length > 1 && view === "chart" && (
        <ul className="legend">
          {legend.map((l) => (
            <li key={l.label}>
              <span className={l.kind === "line" ? "line-key" : "swatch"} style={{ background: `var(${l.color})` }} />
              {l.label}
            </li>
          ))}
        </ul>
      )}
      {view === "chart" ? (
        children
      ) : (
        <div className="table-wrap">
          <table className="data-table">
            <thead>
              <tr>{table.columns.map((c) => <th key={c} scope="col">{c}</th>)}</tr>
            </thead>
            <tbody>
              {table.rows.map((row, i) => (
                <tr key={i}>{row.map((cell, j) => (j === 0 ? <th key={j} scope="row">{cell}</th> : <td key={j}>{cell}</td>))}</tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}
