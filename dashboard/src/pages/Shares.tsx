import { useEffect, useId, useState, type FormEvent } from 'react';
import { api, ApiError } from '../api';
import { ADMIN_REQUIRED, ConfirmDialog, ConnectionLost, LoadError, Skeleton, Time, UNKNOWN_OUTCOME, isAdminRefusal, messageOf, unknownOutcome, useLoad, type Me } from './ui';
import { CountBadge } from '../components/ReactBits';

// Shapes of docs/contracts.md section 11 (/shares). Defined here: types.ts is not owned by this ticket.
export type ShareLevel = 'read' | 'update';
export interface Share {
  id: string;
  type: string;
  record_id: string;
  user_id: string;
  level: ShareLevel;
  expires_at: number;
}
interface ShareList {
  items: Share[];
}

// The only type the server grants (docs/contracts.md section 11); any other is 422.
const RECORD_TYPES = ['order'];
const LEVEL_LABEL: Record<ShareLevel, string> = { read: 'Read', update: 'Read and update' };
const NOT_FOUND = 'No such record or user in your company.';
const MAX_REASON = 200;

// A refusal (a viewer, or an admin whose role was removed) is shown as such, not as a load error.
const FORBIDDEN = 'forbidden';

export default function Shares({ me }: { me: Me }) {
  const admin = me.role === 'admin';
  const { data, error, loading, reload, updatedAt } = useLoad<ShareList | typeof FORBIDDEN>(async () => {
    if (!admin) return FORBIDDEN; // docs/design.md: a viewer makes no request; the server refuses one anyway
    return api<ShareList>('GET', '/shares').catch((e: unknown) => {
      if (isAdminRefusal(e)) return FORBIDDEN;
      throw e;
    });
  });
  const [target, setTarget] = useState<Share | null>(null);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [formError, setFormError] = useState<string | null>(null);
  const [recordType, setRecordType] = useState(RECORD_TYPES[0]);
  const [recordId, setRecordId] = useState('');
  const [email, setEmail] = useState('');
  const [level, setLevel] = useState<ShareLevel>('read');
  const [expires, setExpires] = useState('');
  const [reason, setReason] = useState('');
  const formId = useId();

  const forbidden = data === FORBIDDEN;
  // Expired rows are labelled, never hidden: a wrong browser clock must not take away Withdraw.
  // shortcut: checked on render only; add a timer if the label must appear at the exact second.
  const now = Date.now() / 1000;
  const items = data && data !== FORBIDDEN ? data.items : [];

  // A withdrawn row takes the focused button with it; give keyboard users a place to continue from.
  useEffect(() => {
    if ((notice || actionError) && document.activeElement === document.body) document.getElementById('shares-title')?.focus();
  }, [notice, actionError, data]);

  async function create(ev: FormEvent) {
    ev.preventDefault();
    setNotice(null);
    setActionError(null);
    const expiresAt = Math.floor(new Date(expires).getTime() / 1000);
    if (!recordId.trim() || !email.trim() || !reason.trim() || !expires) {
      setFormError('Fill in every field.');
      return;
    }
    if (!Number.isFinite(expiresAt) || expiresAt * 1000 <= Date.now()) {
      setFormError('Expiry must be in the future.');
      return;
    }
    setFormError(null);
    setBusy(true);
    try {
      await api<Share>('POST', '/shares', {
        type: recordType,
        id: recordId.trim(),
        email: email.trim(),
        level,
        reason: reason.trim(),
        expires_at: expiresAt,
      });
      setRecordId('');
      setEmail('');
      setExpires('');
      setReason('');
      setNotice('Share created.');
      reload();
    } catch (e) {
      // The input stays so the admin can correct it. The list is reloaded: a 409, 503 or lost answer may have changed it.
      reload();
      if (isAdminRefusal(e)) setFormError(ADMIN_REQUIRED);
      else if (e instanceof ApiError && e.status === 404) setFormError(NOT_FOUND);
      else if (!unknownOutcome(e)) setFormError(`Not saved: ${messageOf(e)}`);
      else setFormError(UNKNOWN_OUTCOME);
    } finally {
      setBusy(false);
    }
  }

  async function withdraw() {
    if (!target) return;
    setBusy(true);
    setNotice(null);
    setActionError(null);
    try {
      await api<void>('DELETE', `/shares/${encodeURIComponent(target.id)}`);
      setTarget(null);
      setNotice('Share withdrawn.');
      reload();
    } catch (e) {
      setTarget(null);
      reload();
      if (e instanceof ApiError && e.status === 404) setActionError('This share no longer exists.');
      else if (!unknownOutcome(e)) setActionError(isAdminRefusal(e) ? ADMIN_REQUIRED : `Not saved: ${messageOf(e)}`);
      else setActionError(UNKNOWN_OUTCOME);
    } finally {
      setBusy(false);
    }
  }

  return (
    <section aria-labelledby="shares-title" className="page">
      <div className="page-head">
        <h1 id="shares-title" tabIndex={-1}>Sharing</h1>
        {items.length > 0 && <CountBadge count={items.length} label={`${items.length} shares`} />}
      </div>
      <p className="page-sub">Records one user has shared with another</p>

      {notice && <p className="banner" role="status">{notice}</p>}
      {actionError && <p className="banner error" role="alert">{actionError}</p>}

      {loading && !data && <Skeleton label="Loading shares..." />}
      {error && !data && <LoadError message="Could not load shares." onRetry={reload} />}
      <ConnectionLost since={error && data ? (updatedAt ? new Date(updatedAt * 1000).toLocaleTimeString() : 'earlier') : null} />

      {forbidden && admin && <p className="muted">{ADMIN_REQUIRED}</p>}
      {data && !forbidden && items.length === 0 && <div className="card empty-state"><p>Nothing is shared.</p></div>}

      {items.length > 0 && (
        <div className="card card-table">
          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr>
                  <th scope="col">Record</th>
                  <th scope="col">User ID</th>
                  <th scope="col">Level</th>
                  <th scope="col">Expires</th>
                  <th scope="col">Withdraw</th>
                </tr>
              </thead>
              <tbody>
                {items.map((s) => (
                  <tr key={s.id}>
                    <td className="mono">{s.type} {s.record_id}</td>
                    <td className="mono">{s.user_id}</td>
                    <td>{LEVEL_LABEL[s.level]}</td>
                    <td>
                      <Time ts={s.expires_at} />
                      {s.expires_at <= now && ' (expired)'}
                    </td>
                    <td>
                      <button
                        type="button"
                        className="btn"
                        onClick={() => setTarget(s)}
                        disabled={!admin || busy}
                        aria-label={`Withdraw ${s.type} ${s.record_id} from ${s.user_id}`}
                      >
                        Withdraw
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      <ConfirmDialog
        open={target !== null}
        title="Withdraw share?"
        confirmLabel="Withdraw"
        danger
        busy={busy}
        onConfirm={() => void withdraw()}
        onCancel={() => setTarget(null)}
      >
        {target && (
          <p>
            Withdraw access to {target.type} {target.record_id} for user {target.user_id}. The next request is refused.
          </p>
        )}
      </ConfirmDialog>

      <section className="card" aria-labelledby={`${formId}-title`}>
        <h2 id={`${formId}-title`} className="card-section-title">New share</h2>
        {!admin && <p className="muted">{ADMIN_REQUIRED}</p>}
        <form onSubmit={(ev) => void create(ev)} noValidate>
          <div className="form-grid">
            <label className="field">
              <span>Record type</span>
              <select value={recordType} onChange={(ev) => setRecordType(ev.target.value)} disabled={!admin || busy}>
                {RECORD_TYPES.map((t) => (
                  <option key={t} value={t}>{t}</option>
                ))}
              </select>
            </label>
            <label className="field">
              <span>Record ID</span>
              <input type="text" value={recordId} onChange={(ev) => setRecordId(ev.target.value)} disabled={!admin || busy} required />
            </label>
            <label className="field">
              <span>Grantee email (same company)</span>
              <input type="email" autoComplete="off" value={email} onChange={(ev) => setEmail(ev.target.value)} disabled={!admin || busy} required />
            </label>
            <label className="field">
              <span>Level</span>
              <select value={level} onChange={(ev) => setLevel(ev.target.value as ShareLevel)} disabled={!admin || busy}>
                <option value="read">Read</option>
                <option value="update">Read and update</option>
              </select>
            </label>
            <label className="field">
              <span>Expires</span>
              <input type="datetime-local" value={expires} onChange={(ev) => setExpires(ev.target.value)} disabled={!admin || busy} required />
            </label>
            <label className="field">
              <span>Reason (max {MAX_REASON} characters)</span>
              <input type="text" maxLength={MAX_REASON} value={reason} onChange={(ev) => setReason(ev.target.value)} disabled={!admin || busy} required />
            </label>
          </div>
          {formError && <p className="error" role="alert">{formError}</p>}
          <div className="form-actions">
            <button type="submit" className="btn btn-primary" disabled={!admin || busy}>
              {busy ? 'Saving...' : 'Create share'}
            </button>
          </div>
        </form>
      </section>
    </section>
  );
}
