import type { User } from "../user.ts";

export function Home({ user }: { user: User }) {
  return (
    <section className="card hero">
      <h1>Hello, World!</h1>
      <p>
        Welcome, <strong>{user.name}</strong>. This is a sample enterprise UI.
      </p>
      <p className="muted">Sign-in through Central IAM will be added later; the user shown here is sample data.</p>
    </section>
  );
}
