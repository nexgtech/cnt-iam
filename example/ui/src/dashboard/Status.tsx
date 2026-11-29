import type { StatusLevel } from "../data/metrics.ts";

const ICONS: Record<StatusLevel, string> = { good: "✓", warning: "!", serious: "!", critical: "✕" };
const LABELS: Record<StatusLevel, string> = { good: "Healthy", warning: "Degraded", serious: "Impaired", critical: "Down" };

/** Status never rides on colour alone: icon + label + colour. */
export function StatusBadge({ level, label }: { level: StatusLevel; label?: string }) {
  return (
    <span className={`status-badge ${level}`}>
      <span className="status-icon" aria-hidden="true">{ICONS[level]}</span>
      {label ?? LABELS[level]}
    </span>
  );
}
