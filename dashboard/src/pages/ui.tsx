import { useCallback, useEffect, useId, useRef, useState, type ReactNode } from 'react';
import './pages.css';
import { ApiError } from '../api';

export type { Me } from '../types';

export const ADMIN_REQUIRED = 'Admin role required';

// Only the server's role refusal means "admin role required". Other 403s (origin, CSRF, step-up) keep their own text.
export function isAdminRefusal(e: unknown): boolean {
  return e instanceof ApiError && e.status === 403 && e.message === 'admin role required';
}

export const UNKNOWN_OUTCOME = 'No answer from the server. The change may have gone through: check the current state before you retry.';
// No answer, or a gateway timeout: the server may still have applied the change.
export const unknownOutcome = (e: unknown) => !(e instanceof ApiError) || e.status === 502 || e.status === 504;

export function messageOf(e: unknown): string {
  return e instanceof Error && e.message ? e.message : 'Request failed.';
}

// A write that got no answer must not be reported as not saved.
export const writeError = (e: unknown, refused = 'Not saved') =>
  unknownOutcome(e) ? UNKNOWN_OUTCOME : `${refused}: ${messageOf(e)}`;

export function Time({ ts }: { ts: number | null | undefined }) {
  if (ts == null || !Number.isFinite(ts)) return <span>Unknown time</span>;
  const d = new Date(ts * 1000);
  return <time dateTime={d.toISOString()}>{d.toLocaleString()}</time>;
}

// Loads data once on mount and on reload(). Keeps the last good data on failed reloads.
export function useLoad<T>(load: () => Promise<T>) {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [updatedAt, setUpdatedAt] = useState<number | null>(null);
  const loadRef = useRef(load);
  loadRef.current = load;
  const seq = useRef(0);

  const reload = useCallback(() => {
    const id = ++seq.current;
    loadRef
      .current()
      .then((d) => {
        if (id !== seq.current) return;
        setData(d);
        setError(null);
        setUpdatedAt(Date.now() / 1000);
      })
      .catch((e: unknown) => {
        if (id === seq.current) setError(messageOf(e));
      })
      .finally(() => {
        if (id === seq.current) setLoading(false);
      });
  }, []);

  useEffect(() => {
    reload();
  }, [reload]);

  return { data, setData, error, loading, reload, updatedAt };
}

export function Skeleton({ label, rows = 3 }: { label: string; rows?: number }) {
  return (
    <div role="status">
      <span className="sr-only">{label}</span>
      {Array.from({ length: rows }, (_, i) => (
        <span key={i} className="skeleton" aria-hidden="true" />
      ))}
    </div>
  );
}

export function LoadError({ message, onRetry }: { message: string; onRetry: () => void }) {
  return (
    <div className="banner error" role="alert">
      <span>{message}</span>{' '}
      <button type="button" className="btn" onClick={onRetry}>
        Retry
      </button>
    </div>
  );
}

// The live region stays mounted: a status that appears together with its text is often not announced.
export function ConnectionLost({ since }: { since: string | null }) {
  return (
    <div role="status">
      {since !== null && <p className="banner">Connection lost. Showing data from {since}.</p>}
    </div>
  );
}

export function ConfirmDialog({
  open,
  title,
  confirmLabel,
  danger = false,
  busy = false,
  disabled = false,
  onConfirm,
  onCancel,
  children,
}: {
  open: boolean;
  title: string;
  confirmLabel: string;
  danger?: boolean;
  busy?: boolean;
  disabled?: boolean;
  onConfirm: () => void;
  onCancel: () => void;
  children: ReactNode;
}) {
  const ref = useRef<HTMLDialogElement>(null);
  const cancelRef = useRef<HTMLButtonElement>(null);
  const titleId = useId();

  useEffect(() => {
    const d = ref.current;
    if (!d) return;
    if (open && !d.open) {
      d.showModal();
      // Destructive and other dialogs start on Cancel.
      cancelRef.current?.focus();
    }
    if (!open && d.open) d.close();
  }, [open]);

  return (
    <dialog
      ref={ref}
      className="dialog"
      aria-labelledby={titleId}
      onCancel={(e) => {
        e.preventDefault();
        if (!busy) onCancel();
      }}
    >
      <h2 id={titleId}>{title}</h2>
      <div className="dialog-body">{children}</div>
      <div className="dialog-actions">
        <button type="button" className="btn" ref={cancelRef} onClick={onCancel} disabled={busy}>
          Cancel
        </button>
        <button
          type="button"
          className={danger ? 'btn btn-danger' : 'btn btn-primary'}
          onClick={onConfirm}
          disabled={busy || disabled}
        >
          {busy ? 'Saving...' : confirmLabel}
        </button>
      </div>
    </dialog>
  );
}
