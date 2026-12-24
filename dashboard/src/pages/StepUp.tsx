// Step-up prompt: asks for a fresh code before a refused write is sent once more.
import { useEffect, useRef, useState, type FormEvent } from "react";
import { api, ApiError } from "../api";
import { ConfirmDialog } from "./ui";

export function StepUp({ onDone }: { onDone: (fresh: boolean) => void }) {
  const [value, setValue] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const input = useRef<HTMLInputElement>(null);

  useEffect(() => input.current?.focus(), []);

  async function confirm(event?: FormEvent) {
    event?.preventDefault();
    const given = value.trim();
    // The server ends the session if a second code arrives while the first is being checked.
    if (busy || !given) return;
    setBusy(true);
    setError(null);
    try {
      await api<void>("POST", "/auth/step-up", /^\d{6}$/.test(given) ? { code: given } : { recovery_code: given });
      onDone(true);
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) return onDone(false); // session ended: sign in again
      setValue("");
      setBusy(false);
      const limited = err instanceof ApiError && err.status === 429;
      const invalid = err instanceof ApiError && err.status === 422;
      setError(limited ? "Too many attempts. Wait a moment, then try again."
        : invalid ? "That code is not valid." : "The code could not be checked. Try again.");
    }
  }

  return (
    <ConfirmDialog open title="Enter a code to continue" confirmLabel="Continue" busy={busy} disabled={!value.trim()}
      onConfirm={() => void confirm()} onCancel={() => onDone(false)}>
      <form onSubmit={(e) => void confirm(e)}>
        <p>A wrong code signs you out.</p>
        {error && <p className="error" role="alert">{error}</p>}
        <label className="field">
          <span>Authenticator code or recovery code</span>
          <input ref={input} name="code" autoComplete="one-time-code" maxLength={11} value={value}
            onChange={(e) => setValue(e.target.value)} />
        </label>
      </form>
    </ConfirmDialog>
  );
}
