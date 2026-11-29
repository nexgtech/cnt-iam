# Platform Insights

A React + TypeScript (Vite) dashboard of Central IAM platform metrics: sign-ins, tokens, failures, MFA coverage, service health and expiring client secrets. It gets its data from the **Platform Insights API** (`example/api`), which serves sample data. It is **not integrated with Central IAM sign-in yet**: the signed-in user is sample data, and "Log out" only switches to a signed-out screen.

Run the API and the UI in two terminals:

```sh
cd example/api && uv sync && uv run uvicorn insight_api.main:create_app --factory --port 8100
cd example/ui  && npm install && npm run dev      # http://localhost:3000/insight-ui/
```

```sh
npm run check      # ESLint + tsc + production build
```

## How the UI reaches the API

The browser calls `/insight-api/...` on the UI's own origin. The Vite dev server and `npm run preview` forward those requests to the API (`proxy` in `vite.config.ts`), so there is no CORS and no API host in the browser bundle.

| Setting | Default | Purpose |
|---|---|---|
| `INSIGHT_API_URL` (in `.env` or the shell) | `http://localhost:8100` | Where the Vite proxy sends `/insight-api`. Not exposed to the browser. |
| `VITE_INSIGHT_API_BASE` (build time) | `/insight-api` | The path or URL the browser calls. In production, route `/insight-api` to the API at the gateway, or set this to the API's URL and allow the UI origin in the API's `INSIGHT_CORS_ORIGINS`. |

Data loading:
- One filter change makes one set of API calls (summary, daily, credentials, services, tenants, health), so every number on the page comes from the same moment.
- A newer filter cancels the request in flight, so a slow old response can't overwrite it.
- While new data loads, the current view stays on screen, dimmed.
- If the API can't be reached, the page says how to start it and offers **Try again**. If a refresh fails, the last data stays visible with a warning.
- **Refresh** re-fetches everything; "Updated" shows when the data was last loaded.

The app is served under the path **`/insight-ui/`** (set as `base` in `vite.config.ts`), in development, `npm run preview` and the production build, so it can sit behind a gateway path. Deploy the contents of `dist/` at `/insight-ui/` on the web server.

## Layout

| Path | Contents |
|---|---|
| `src/App.tsx` | Signed-in/signed-out state, page switching, light/dark theme |
| `src/components/NavBar.tsx` | Brand, **Dashboard** tab, theme toggle, user menu (**My profile**, **Log out**) |
| `src/pages/Dashboard.tsx` | The dashboard (default page) |
| `src/pages/Profile.tsx` | User profile, opened from the user menu |
| `src/pages/SignedOut.tsx` | Shown after logout |
| `src/data/metrics.ts` | API client and response types |
| `src/data/useDashboard.ts` | Loads the dashboard for a filter: cancels stale requests, keeps the last data while loading |
| `src/dashboard/` | Chart components: line chart (crosshair + tooltip), bars, segmented bar, stat tiles, status badges |
| `src/user.ts` | Sample user; replace with the real session when IAM is added |

## Dashboard

- **Filters** (date range 7/30/90 days, tenant) sit in one row and scope every number on the page. Deltas compare with the previous period of the same length.
- **Hero figure** (sign-ins) plus stat tiles with 12-point sparklines.
- **Charts**: sign-ins per day, tokens by grant type, failures by reason, sign-ins by tenant, MFA vs password share. Each has a **Table** view. Line charts have a crosshair tooltip and keyboard support (focus the chart, use ← / →).
- **Service health** and **credentials needing attention**: status shown with an icon and a label, not colour alone.
- Data is loaded from the API for each filter; see *How the UI reaches the API*.
- Light and dark themes, each with its own colours. The chart palette was checked for colour-blind separation.

To change the numbers, edit `example/api/insight_api/data/platform-metrics.json`, then restart the API.

## Responsive

Checked at 320, 360, 375, 414, 768, 1024, 1280, 1440 and 1920 px wide: no horizontal page overflow on any page, the user menu stays on screen, and no labels are cut off.

| Width | Layout |
|---|---|
| ≥ 1200 px | Six stat tiles in one row; charts two and three across |
| 800–1199 px | Stat tiles three across; charts two across |
| < 800 px | Stat tiles two across; one chart per row; the wide health table scrolls inside its card |
| ≤ 480 px | Short range labels ("7 days"), bar labels above the bars, end labels moved to the legend, credential rows stacked, app name collapses to its icon |
| < 360 px | Stat tiles one per row |

## Later: Central IAM integration

Central IAM does not support browser-only apps as public clients (ADR-025). When sign-in is added, this UI will sit behind a backend-for-frontend that holds the tokens, and `src/user.ts` will read the user from it. A reference implementation was committed earlier (`git show aef66c5 -- example/ui`).
