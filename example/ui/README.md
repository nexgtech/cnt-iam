# Sample enterprise UI (React)

A static React + TypeScript app (Vite) for the enterprise UI. It is **not integrated with Central IAM yet**: the signed-in user is sample data in `src/user.ts`, and "Log out" only switches the app to a signed-out screen.

```sh
cd example/ui
npm install
npm run dev        # http://localhost:3000
npm run check      # ESLint + tsc + production build
```

## What's in it

| Path | Contents |
|---|---|
| `src/App.tsx` | Signed-in/signed-out state, page switching, light/dark theme |
| `src/pages/Dashboard.tsx` | Platform metrics dashboard (default page) |
| `src/data/platform-metrics.json` | Static sample metrics: 180 days × 4 tenants, service health, credential expiry |
| `src/data/metrics.ts` | Types and aggregation: every number derives from one filter (range + tenant) |
| `src/dashboard/` | Chart components: line chart (crosshair + tooltip), bars, segmented bar, stat tiles, status badges |
| `src/components/NavBar.tsx` | Top nav with **Dashboard**, **Home** and **Profile** tabs, a theme toggle, and a user menu (**My profile**, **Log out**) that closes on outside click or Escape |
| `src/pages/Home.tsx` | Hello World page |
| `src/pages/Profile.tsx` | User profile (name, email, job title, department, organization, roles) |
| `src/pages/SignedOut.tsx` | Shown after logout, with "Sign in again" |
| `src/user.ts` | Sample user. Replace with the real session when IAM is added |

## Later: Central IAM integration

Central IAM does not support browser-only apps as public clients (ADR-025). When sign-in is added, this UI will sit behind a backend-for-frontend that holds the tokens, and `src/user.ts` will read the user from that backend. A complete reference implementation was committed earlier (`git show aef66c5 -- example/ui`).

## Dashboard

- **Filters** (date range 7/30/90 days, tenant) sit in one row and scope every number on the page. Deltas compare with the previous period of the same length.
- **Hero figure** (sign-ins) plus stat tiles with 12-point sparklines.
- **Charts**: sign-ins per day, tokens by grant type, failures by reason, sign-ins by tenant, MFA vs password share. Each has a **Table** view. Line charts have a crosshair tooltip and keyboard support (focus the chart, use ← / →).
- **Service health** and **credentials needing attention**: status shown with an icon and a label, not colour alone.
- Light and dark themes, each with its own colours. The chart palette was checked for colour-blind separation.

To change the numbers, edit `src/data/platform-metrics.json`; its shape is typed in `src/data/metrics.ts`. When the real API exists, replace the JSON import with a fetch that returns the same shape.
