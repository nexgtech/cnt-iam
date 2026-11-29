import { useState } from "react";
import { NavBar, type Page } from "./components/NavBar.tsx";
import { Home } from "./pages/Home.tsx";
import { Profile } from "./pages/Profile.tsx";
import { SignedOut } from "./pages/SignedOut.tsx";
import { SAMPLE_USER } from "./user.ts";

export function App() {
  const [signedIn, setSignedIn] = useState(true);
  const [page, setPage] = useState<Page>("home");

  if (!signedIn) {
    return (
      <SignedOut
        onSignIn={() => {
          setPage("home");
          setSignedIn(true);
        }}
      />
    );
  }

  return (
    <>
      <NavBar user={SAMPLE_USER} page={page} onNavigate={setPage} onLogout={() => setSignedIn(false)} />
      <main className="content">
        {page === "home" && <Home user={SAMPLE_USER} />}
        {page === "profile" && <Profile user={SAMPLE_USER} />}
      </main>
    </>
  );
}
