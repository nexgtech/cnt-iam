export function SignedOut({ onSignIn }: { onSignIn: () => void }) {
  return (
    <main className="center">
      <section className="card hero">
        <p className="brand-mark large" aria-hidden="true">◆</p>
        <h1>You have signed out</h1>
        <p className="muted">IAM Platform Insights. This sample has no real sign-in yet.</p>
        <button type="button" onClick={onSignIn}>
          Sign in again
        </button>
      </section>
    </main>
  );
}
