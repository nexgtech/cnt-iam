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
| `src/App.tsx` | Signed-in/signed-out state and page switching |
| `src/components/NavBar.tsx` | Top nav with **Home** and **Profile** tabs, and a user menu (**My profile**, **Log out**) that closes on outside click or Escape |
| `src/pages/Home.tsx` | Hello World page |
| `src/pages/Profile.tsx` | User profile (name, email, job title, department, organization, roles) |
| `src/pages/SignedOut.tsx` | Shown after logout, with "Sign in again" |
| `src/user.ts` | Sample user. Replace with the real session when IAM is added |

## Later: Central IAM integration

Central IAM does not support browser-only apps as public clients (ADR-025). When sign-in is added, this UI will sit behind a backend-for-frontend that holds the tokens, and `src/user.ts` will read the user from that backend. A complete reference implementation was committed earlier (`git show aef66c5 -- example/ui`).
