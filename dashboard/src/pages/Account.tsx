// Change of password.
import { useState, type FormEvent } from "react";
import { api } from "../api";
import { ConfirmDialog, messageOf } from "./ui";

export function ChangePassword({ onClose, onChanged }: { onClose: () => void; onChanged: () => void }) {
  const [current, setCurrent] = useState("");
  const [next, setNext] = useState("");
  const [repeat, setRepeat] = useState("");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function save(event?: FormEvent) {
    event?.preventDefault();
    if (busy) return; // Enter is not blocked by the disabled button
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
