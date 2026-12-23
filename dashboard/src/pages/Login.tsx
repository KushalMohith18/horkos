import { useState, type FormEvent } from "react";
import { api, ApiError } from "../api";
import type { LoginResponse, Me } from "../types";

interface Props {
  sessionEnded: boolean;
  onSignedIn: (me: Me, csrfToken: string) => void;
}

function loginMessage(err: unknown): string {
  if (err instanceof ApiError && err.status === 401) return "Username or password is wrong.";
  if (err instanceof ApiError && err.status === 429) return "Too many attempts. Wait a moment, then try again.";
  return "Sign-in is unavailable. Try again.";
}

export default function Login({ sessionEnded, onSignedIn }: Props) {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const result = await api<LoginResponse>("POST", "/auth/login", { username, password });
      setPassword("");
      onSignedIn({ username: result.username, company: result.company, role: result.role }, result.csrf_token);
    } catch (err) {
      setPassword("");
      setError(loginMessage(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <main id="content" className="login-wrap">
      <form className="card login" onSubmit={submit} aria-labelledby="login-title">
        <h1 id="login-title" className="page-title">Sign in to Horkos</h1>
        {sessionEnded && <p className="banner" role="status">Your session ended. Sign in again.</p>}
        {error && <p className="error" role="alert">{error}</p>}
        <label className="field">
          <span>Username</span>
          <input
            name="username"
            autoComplete="username"
            maxLength={64}
            required
            value={username}
            onChange={(e) => setUsername(e.target.value)}
          />
        </label>
        <label className="field">
          <span>Password</span>
          <input
            name="password"
            type="password"
            autoComplete="current-password"
            maxLength={256}
            required
            value={password}
            onChange={(e) => setPassword(e.target.value)}
          />
        </label>
        <button type="submit" className="btn btn-primary" disabled={busy}>
          {busy ? "Signing in..." : "Sign in"}
        </button>
      </form>
    </main>
  );
}
