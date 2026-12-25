import { useState, type FormEvent, type ReactNode } from "react";
import { api, ApiError } from "../api";
import type { LoginResponse, Me, NextStep } from "../types";

interface Props {
  sessionEnded: boolean;
  onSignedIn: (me: Me, csrfToken: string) => void;
}

// The server decides the next step. Nothing entered or shown here is stored in the browser.
type Step =
  | { name: "credentials" }
  | { name: "password" }
  | { name: "enroll"; secret: string | null } // null until the setup key is fetched, so a failed fetch can be retried
  | { name: "verify"; recovery: boolean }
  | { name: "recovery"; codes: string[]; session: LoginResponse };

type Next = { next: NextStep };

function loginMessage(err: unknown): string {
  if (err instanceof ApiError) {
    if (err.status === 429) return "Too many attempts. Wait a moment, then try again.";
    if (err.status === 422) return err.message;
    if (err.status === 401) {
      if (err.message === "sign in again") return "Your sign-in timed out. Sign in again.";
      if (err.message === "code is wrong") return "That code is not valid.";
      if (err.message === "setup code is wrong") return "That setup code is not valid.";
      return "Username or password is wrong.";
    }
  }
  return "Sign-in is unavailable. Try again.";
}

const codeProps = { inputMode: "numeric", autoComplete: "one-time-code", pattern: "[0-9]{6}", maxLength: 6 } as const;

export default function Login({ sessionEnded, onSignedIn }: Props) {
  const [step, setStep] = useState<Step>({ name: "credentials" });
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  function signedIn(result: LoginResponse) {
    onSignedIn({ username: result.username, company: result.company, role: result.role }, result.csrf_token);
  }

  async function fetchSecret() {
    const { secret } = await api<{ secret: string }>("POST", "/auth/mfa/enroll");
    setStep({ name: "enroll", secret });
  }

  async function goTo(next: NextStep) {
    if (next === "enroll") {
      try {
        await fetchSecret();
      } catch (err) {
        // The password may already be changed here, so leave a step that retries without it.
        setStep({ name: "enroll", secret: null });
        throw err;
      }
    } else {
      setStep(next === "password" ? { name: "password" } : { name: "verify", recovery: false });
    }
  }

  async function send(value: (name: string) => string) {
    if (step.name === "credentials") {
      const body = { username: value("username"), password: value("password") };
      await goTo((await api<Next>("POST", "/auth/login", body)).next);
    } else if (step.name === "password") {
      if (value("new_password") !== value("repeat")) throw new ApiError(422, "The two passwords do not match.");
      const body = { new_password: value("new_password"), setup_code: value("setup_code").trim() };
      await goTo((await api<Next>("POST", "/auth/password", body)).next);
    } else if (step.name === "enroll") {
      if (step.secret === null) return fetchSecret();
      const { recovery_codes, ...session } = await api<LoginResponse & { recovery_codes: string[] }>(
        "POST", "/auth/mfa/enroll/confirm", { code: value("code") });
      setStep({ name: "recovery", codes: recovery_codes, session });
    } else if (step.name === "verify") {
      const body = step.recovery ? { recovery_code: value("recovery_code").trim() } : { code: value("code") };
      signedIn(await api<LoginResponse>("POST", "/auth/mfa/verify", body));
    } else {
      signedIn(step.session);
    }
  }

  async function submit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const form = event.currentTarget;
    const data = new FormData(form);
    setBusy(true);
    setError(null);
    try {
      await send((name) => String(data.get(name) ?? ""));
    } catch (err) {
      form.querySelectorAll<HTMLInputElement>("input:not([name=username])").forEach((input) => (input.value = ""));
      if (err instanceof ApiError && err.message === "sign in again") setStep({ name: "credentials" });
      setError(loginMessage(err));
    } finally {
      setBusy(false);
    }
  }

  const field = (label: string, props: React.InputHTMLAttributes<HTMLInputElement>): ReactNode => (
    <label className="field">
      <span>{label}</span>
      <input required {...props} />
    </label>
  );

  return (
    <main id="content" className="login-wrap">
      {/* A new form per step: nothing typed carries over, and focus starts on its first field. */}
      <form key={step.name + String(step.name === "verify" && step.recovery)} className="card login" onSubmit={submit}
        aria-labelledby="login-title">
        <div className="login-brand">
          <svg className="brand-mark" viewBox="0 0 24 24" aria-hidden="true" focusable="false">
            <rect width="24" height="24" rx="6" fill="#0f172a" stroke="#38bdf8" strokeWidth="1.5" />
            <path d="M7 6v12M17 6v12M7 12h10" stroke="#e2e8f0" strokeWidth="2.2" strokeLinecap="round" />
            <circle cx="12" cy="12" r="2" fill="#38bdf8" />
          </svg>
          <span className="brand-text">
            <strong>Horkos</strong>
            <span className="brand-sub">API Gateway</span>
          </span>
        </div>
        <h1 id="login-title" className="page-title">Sign in to Horkos</h1>
        {sessionEnded && step.name === "credentials" && (
          <p className="banner" role="status">Your session ended. Sign in again.</p>
        )}
        {error && <p className="error" role="alert">{error}</p>}
        {step.name === "credentials" && (
          <>
            {field("Username", { name: "username", autoComplete: "username", maxLength: 64, autoFocus: true })}
            {field("Password", { name: "password", type: "password", autoComplete: "current-password", maxLength: 256 })}
          </>
        )}
        {step.name === "password" && (
          <>
            <p>Choose a new password of at least 12 characters. The setup code is given to you with your account.</p>
            {field("Setup code", { name: "setup_code", autoComplete: "off", maxLength: 64, autoFocus: true })}
            {field("New password", { name: "new_password", type: "password", autoComplete: "new-password", minLength: 12, maxLength: 256 })}
            {field("New password again", { name: "repeat", type: "password", autoComplete: "new-password", maxLength: 256 })}
          </>
        )}
        {step.name === "enroll" && step.secret === null && (
          <p>Your setup key did not load. Press Continue to try again.</p>
        )}
        {step.name === "enroll" && step.secret !== null && (
          <>
            <p>Add this setup key to your authenticator app, then enter the 6-digit code it shows.</p>
            <p><code className="secret">{step.secret}</code></p>
            {field("Code", { name: "code", ...codeProps, autoFocus: true })}
          </>
        )}
        {step.name === "verify" && (
          <>
            {step.recovery
              ? field("Recovery code", { name: "recovery_code", autoComplete: "off", maxLength: 11, autoFocus: true })
              : field("Code from your authenticator app", { name: "code", ...codeProps, autoFocus: true })}
            <p>
              <button type="button" className="link-btn" onClick={() => setStep({ name: "verify", recovery: !step.recovery })}>
                {step.recovery ? "Use an authenticator code instead" : "Use a recovery code instead"}
              </button>
            </p>
          </>
        )}
        {step.name === "recovery" && (
          <>
            <p>Each recovery code works once if you lose your authenticator. They are shown only now.</p>
            <ul aria-label="Recovery codes">
              {step.codes.map((code) => <li key={code}><code>{code}</code></li>)}
            </ul>
            <label className="check">
              <input type="checkbox" required autoFocus /> I have saved these codes
            </label>
          </>
        )}
        {/* The retry step has no field, so the button takes focus. */}
        <button type="submit" className="btn btn-primary" disabled={busy}
          ref={step.name === "enroll" && step.secret === null && !busy ? (el) => el?.focus() : undefined}>
          {busy ? "Signing in..." : step.name === "credentials" ? "Sign in" : "Continue"}
        </button>
      </form>
    </main>
  );
}
