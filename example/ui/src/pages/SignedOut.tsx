export function SignedOut({ onSignIn }: { onSignIn: () => void }) {
  return (
    <main className="center">
      <section className="card hero">
        <h1>You have signed out</h1>
        <p className="muted">This sample has no real sign-in yet.</p>
        <button type="button" onClick={onSignIn}>
          Sign in again
        </button>
      </section>
    </main>
  );
}
