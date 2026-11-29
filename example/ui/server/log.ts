// Structured JSON logs. Callers pass event names and safe fields only: never
// tokens, codes, cookies, assertions or the PKCE verifier.

type Level = "info" | "warn" | "error";

export function log(level: Level, event: string, fields: Record<string, string | number | boolean> = {}): void {
  if (process.env.SAMPLE_UI_SILENT === "1") return;
  const line = JSON.stringify({ ts: new Date().toISOString(), level, event, ...fields });
  if (level === "info") console.log(line);
  else console.error(line);
}
