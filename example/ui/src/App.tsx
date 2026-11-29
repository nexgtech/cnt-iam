import { useEffect, useState } from "react";
import { NavBar, type Page, type Theme } from "./components/NavBar.tsx";
import { Dashboard } from "./pages/Dashboard.tsx";
import { Home } from "./pages/Home.tsx";
import { Profile } from "./pages/Profile.tsx";
import { SignedOut } from "./pages/SignedOut.tsx";
import { SAMPLE_USER } from "./user.ts";

function initialTheme(): Theme {
  const saved = localStorage.getItem("theme");
  if (saved === "light" || saved === "dark") return saved;
  return window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
}

export function App() {
  const [signedIn, setSignedIn] = useState(true);
  const [page, setPage] = useState<Page>("dashboard");
  const [theme, setTheme] = useState<Theme>(initialTheme);

  useEffect(() => {
    document.documentElement.dataset.theme = theme;
  }, [theme]);

  const toggleTheme = () =>
    setTheme((t) => {
      const next = t === "dark" ? "light" : "dark";
      localStorage.setItem("theme", next);
      return next;
    });

  if (!signedIn) {
    return (
      <SignedOut
        onSignIn={() => {
          setPage("dashboard");
          setSignedIn(true);
        }}
      />
    );
  }

  return (
    <>
      <NavBar
        user={SAMPLE_USER}
        page={page}
        onNavigate={setPage}
        onLogout={() => setSignedIn(false)}
        theme={theme}
        onToggleTheme={toggleTheme}
      />
      <main className={page === "dashboard" ? "content wide" : "content"}>
        {page === "dashboard" && <Dashboard />}
        {page === "home" && <Home user={SAMPLE_USER} />}
        {page === "profile" && <Profile user={SAMPLE_USER} />}
      </main>
    </>
  );
}
