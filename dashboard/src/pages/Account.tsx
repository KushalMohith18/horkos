// Step-up prompt and change of password. The server decides when a fresh code is needed.
import { useEffect, useRef, useState, type FormEvent } from "react";
import { api, ApiError } from "../api";
import { ConfirmDialog, messageOf } from "./ui";

export function StepUp({ onDone }: { onDone: (fresh: boolean) => void }) {
  const [value, setValue] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const input = useRef<HTMLInputElement>(null);

  useEffect(() => input.current?.focus(), []);

  async function confirm(event?: FormEvent) {
    event?.preventDefault();
    const given = value.trim();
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
      setError(limited ? "Too many attempts. Wait a moment, then try again." : "That code is not valid.");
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
          <input ref={input} autoComplete="one-time-code" maxLength={11} value={value}
            onChange={(e) => setValue(e.target.value)} />
        </label>
      </form>
    </ConfirmDialog>
  );
}

export function ChangePassword({ onClose, onChanged }: { onClose: () => void; onChanged: () => void }) {
  const [current, setCurrent] = useState("");
  const [next, setNext] = useState("");
  const [repeat, setRepeat] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function save(event?: FormEvent) {
    event?.preventDefault();
    if (next !== repeat) {
      setError("The two passwords do not match.");
      return;
    }
    setBusy(true);
    setError(null);
    try {
      await api<void>("POST", "/auth/password", { current_password: current, new_password: next });
      onChanged();
    } catch (err) {
      setBusy(false);
      setError(`Not saved: ${messageOf(err)}`);
    }
  }

  const field = (label: string, value: string, set: (v: string) => void, autoComplete: string) => (
    <label className="field">
      <span>{label}</span>
      <input type="password" autoComplete={autoComplete} maxLength={256} value={value}
        onChange={(e) => set(e.target.value)} />
    </label>
  );

  return (
    <ConfirmDialog open title="Change password" confirmLabel="Change password" busy={busy}
      disabled={!current || next.length < 12 || !repeat} onConfirm={() => void save()} onCancel={onClose}>
      <form onSubmit={(e) => void save(e)}>
        <p>At least 12 characters. You are signed out everywhere afterwards.</p>
        {error && <p className="error" role="alert">{error}</p>}
        {field("Current password", current, setCurrent, "current-password")}
        {field("New password", next, setNext, "new-password")}
        {field("New password again", repeat, setRepeat, "new-password")}
        {/* lets Enter submit */}
        <button type="submit" hidden />
      </form>
    </ConfirmDialog>
  );
}
