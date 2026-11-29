// Server-side session store. Tokens never leave the BFF: the browser holds only
// an opaque, random session ID in a __Host- cookie.
//
// In-memory on purpose (a sample). A real deployment with several replicas
// would use Redis, encrypting tokens at rest.

import { randomBytes } from "node:crypto";

export interface LoginTransaction {
  state: string;
  nonce: string;
  codeVerifier: string;
  returnTo: string;
  expiresAt: number;
}

export interface Session {
  id: string;
  csrfToken: string;
  sub: string;
  /** Central IAM SSO session ID (ID token `sid`), used by back-channel logout. */
  sid: string;
  idToken: string;
  idTokenClaims: Record<string, unknown>;
  accessToken: string;
  accessTokenExpiresAt: number;
  refreshToken: string | null;
  scope: string;
  createdAt: number;
  lastSeenAt: number;
  /** In-flight refresh, shared so concurrent requests never replay a refresh token. */
  refreshing: Promise<void> | null;
}

export type NewSession = Omit<Session, "id" | "csrfToken" | "createdAt" | "lastSeenAt" | "refreshing">;

/** 256-bit random value, base64url. */
export function randomToken(): string {
  return randomBytes(32).toString("base64url");
}

export class SessionStore {
  private readonly sessions = new Map<string, Session>();
  private readonly transactions = new Map<string, LoginTransaction>();
  private readonly idleMs: number;
  private readonly absoluteMs: number;
  private readonly now: () => number;

  constructor(idleSeconds: number, absoluteSeconds: number, now: () => number = Date.now) {
    this.idleMs = idleSeconds * 1000;
    this.absoluteMs = absoluteSeconds * 1000;
    this.now = now;
  }

  createTransaction(txn: Omit<LoginTransaction, "expiresAt">): string {
    this.sweep();
    const id = randomToken();
    this.transactions.set(id, { ...txn, expiresAt: this.now() + 10 * 60 * 1000 });
    return id;
  }

  /** Single use: the transaction is removed whether or not it is still valid. */
  takeTransaction(id: string | undefined): LoginTransaction | null {
    if (!id) return null;
    const txn = this.transactions.get(id);
    this.transactions.delete(id);
    if (!txn || txn.expiresAt <= this.now()) return null;
    return txn;
  }

  /** Always a fresh ID on login (session-fixation defence). */
  create(data: NewSession): Session {
    this.sweep();
    const now = this.now();
    const session: Session = {
      ...data,
      id: randomToken(),
      csrfToken: randomToken(),
      createdAt: now,
      lastSeenAt: now,
      refreshing: null,
    };
    this.sessions.set(session.id, session);
    return session;
  }

  /** Returns the session and records activity, or null if missing or expired. */
  get(id: string | undefined): Session | null {
    if (!id) return null;
    const session = this.sessions.get(id);
    if (!session) return null;
    const now = this.now();
    if (now - session.lastSeenAt > this.idleMs || now - session.createdAt > this.absoluteMs) {
      this.sessions.delete(id);
      return null;
    }
    session.lastSeenAt = now;
    return session;
  }

  expiresAt(session: Session): number {
    return Math.min(session.lastSeenAt + this.idleMs, session.createdAt + this.absoluteMs);
  }

  destroy(id: string): void {
    this.sessions.delete(id);
  }

  /** Back-channel logout: end every session for this Central IAM SSO session (or user). */
  destroyMatching(match: { sid?: string; sub?: string }): number {
    let count = 0;
    for (const [id, session] of this.sessions) {
      const sidMatches = match.sid === undefined || session.sid === match.sid;
      const subMatches = match.sub === undefined || session.sub === match.sub;
      if (sidMatches && subMatches) {
        this.sessions.delete(id);
        count += 1;
      }
    }
    return count;
  }

  private sweep(): void {
    const now = this.now();
    for (const [id, txn] of this.transactions) if (txn.expiresAt <= now) this.transactions.delete(id);
    for (const [id, s] of this.sessions) {
      if (now - s.lastSeenAt > this.idleMs || now - s.createdAt > this.absoluteMs) this.sessions.delete(id);
    }
  }
}
