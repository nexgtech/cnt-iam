/// <reference types="vite/client" />

interface ImportMetaEnv {
  /** Where the Platform Insights API is served. Defaults to /insight-api (proxied in dev). */
  readonly VITE_INSIGHT_API_BASE?: string;
}

interface ImportMeta {
  readonly env: ImportMetaEnv;
}
