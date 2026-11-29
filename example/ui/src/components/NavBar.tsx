import { useEffect, useRef, useState } from "react";
import { initials, type User } from "../user.ts";

export type Page = "dashboard" | "profile";
export type Theme = "light" | "dark";

interface NavBarProps {
  user: User;
  page: Page;
  onNavigate: (page: Page) => void;
  onLogout: () => void;
  theme: Theme;
  onToggleTheme: () => void;
}

const TABS: { id: Page; label: string }[] = [
  { id: "dashboard", label: "Dashboard" },
];

export function NavBar({ user, page, onNavigate, onLogout, theme, onToggleTheme }: NavBarProps) {
  const [menuOpen, setMenuOpen] = useState(false);
  const menuRef = useRef<HTMLDivElement>(null);

  // Close the user menu on outside click or Escape.
  useEffect(() => {
    if (!menuOpen) return;
    const onClick = (e: MouseEvent) => {
      if (menuRef.current && !menuRef.current.contains(e.target as Node)) setMenuOpen(false);
    };
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") setMenuOpen(false);
    };
    document.addEventListener("mousedown", onClick);
    document.addEventListener("keydown", onKey);
    return () => {
      document.removeEventListener("mousedown", onClick);
      document.removeEventListener("keydown", onKey);
    };
  }, [menuOpen]);

  return (
    <header className="navbar">
      <span className="brand">
        <span className="brand-mark" aria-hidden="true">◆</span>
        <span className="brand-name">IAM Platform Insights</span>
      </span>
      <nav className="tabs" aria-label="Main">
        {TABS.map((tab) => (
          <button
            key={tab.id}
            type="button"
            className={page === tab.id ? "tab active" : "tab"}
            aria-current={page === tab.id ? "page" : undefined}
            onClick={() => onNavigate(tab.id)}
          >
            {tab.label}
          </button>
        ))}
      </nav>
      <button
        type="button"
        className="theme-toggle"
        onClick={onToggleTheme}
        aria-label={theme === "dark" ? "Switch to light theme" : "Switch to dark theme"}
        title={theme === "dark" ? "Light theme" : "Dark theme"}
      >
        {theme === "dark" ? "☀" : "☾"}
      </button>
      <div className="user-menu" ref={menuRef}>
        <button
          type="button"
          className="avatar-button"
          aria-haspopup="menu"
          aria-expanded={menuOpen}
          onClick={() => setMenuOpen((open) => !open)}
        >
          <span className="avatar">{initials(user.name)}</span>
          <span className="user-name">{user.name}</span>
          <span aria-hidden="true">▾</span>
        </button>
        {menuOpen && (
          <div className="dropdown" role="menu">
            <div className="dropdown-header">
              <strong>{user.name}</strong>
              <span>{user.email}</span>
            </div>
            <button
              type="button"
              role="menuitem"
              onClick={() => {
                setMenuOpen(false);
                onNavigate("profile");
              }}
            >
              My profile
            </button>
            <button
              type="button"
              role="menuitem"
              className="danger"
              onClick={() => {
                setMenuOpen(false);
                onLogout();
              }}
            >
              Log out
            </button>
          </div>
        )}
      </div>
    </header>
  );
}
