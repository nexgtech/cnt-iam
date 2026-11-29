# Platform Insights

A React + TypeScript (Vite) dashboard of Central IAM platform metrics: sign-ins, tokens, failures, MFA coverage, service health and expiring client secrets. It reads **static sample data** from `src/data/platform-metrics.json` and is **not integrated with Central IAM yet**. The signed-in user is sample data, and "Log out" only switches to a signed-out screen.

```sh
cd example/ui
npm install
npm run dev        # http://localhost:3000/insight-ui/
npm run check      # ESLint + tsc + production build
```

The app is served under the path **`/insight-ui/`** (set as `base` in `vite.config.ts`), in development, `npm run preview` and the production build, so it can sit behind a gateway path. Deploy the contents of `dist/` at `/insight-ui/` on the web server.

## Layout

| Path | Contents |
|---|---|
| `src/App.tsx` | Signed-in/signed-out state, page switching, light/dark theme |
| `src/components/NavBar.tsx` | Brand, **Dashboard** tab, theme toggle, user menu (**My profile**, **Log out**) |
| `src/pages/Dashboard.tsx` | The dashboard (default page) |
| `src/pages/Profile.tsx` | User profile, opened from the user menu |
| `src/pages/SignedOut.tsx` | Shown after logout |
| `src/data/platform-metrics.json` | Sample metrics: 180 days × 4 tenants, service health, credential expiry |
| `src/data/metrics.ts` | Types and aggregation: every number derives from one filter (range + tenant) |
| `src/dashboard/` | Chart components: line chart (crosshair + tooltip), bars, segmented bar, stat tiles, status badges |
| `src/user.ts` | Sample user; replace with the real session when IAM is added |

## Dashboard

- **Filters** (date range 7/30/90 days, tenant) sit in one row and scope every number on the page. Deltas compare with the previous period of the same length.
- **Hero figure** (sign-ins) plus stat tiles with 12-point sparklines.
- **Charts**: sign-ins per day, tokens by grant type, failures by reason, sign-ins by tenant, MFA vs password share. Each has a **Table** view. Line charts have a crosshair tooltip and keyboard support (focus the chart, use ← / →).
- **Service health** and **credentials needing attention**: status shown with an icon and a label, not colour alone.
- Light and dark themes, each with its own colours. The chart palette was checked for colour-blind separation.

To change the numbers, edit the JSON; its shape is typed in `src/data/metrics.ts`. When the real API exists, replace the JSON import with a fetch that returns the same shape.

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
