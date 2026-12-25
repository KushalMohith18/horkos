import { useEffect, useRef, useState } from 'react';
import { api, ApiError } from '../api';
import { ADMIN_REQUIRED, ConfirmDialog, ConnectionLost, LoadError, Skeleton, Time, UNKNOWN_OUTCOME, isAdminRefusal, messageOf, unknownOutcome, useLoad, type Me } from './ui';
import { CountBadge } from '../components/ReactBits';

// Shapes of docs/contracts.md section 11 (GET /blocks). Defined here: types.ts is not owned by this ticket.
interface RevokedSession {
  session_ref: string;
  user_id: string;
  reason: string;
  since: number;
  until: number;
}
interface LockedUser {
  user_id: string;
  reason: string;
  since: number;
  until: number;
}
interface BlockList {
  revoked_sessions: RevokedSession[];
  locked_users: LockedUser[];
}

type Target = { kind: 'session'; ref: string; user_id: string } | { kind: 'user'; user_id: string };

const MAX_REASON = 500;

function Until({ ts }: { ts: number }) {
  const left = Math.ceil(ts - Date.now() / 1000);
  if (!Number.isFinite(left)) return <Time ts={ts} />;
  const text = left <= 0 ? 'Expired' : left < 3600 ? `${Math.ceil(left / 60)} min left` : `${Math.floor(left / 3600)} h ${Math.ceil((left % 3600) / 60)} min left`;
  return <time dateTime={new Date(ts * 1000).toISOString()} title={new Date(ts * 1000).toLocaleString()}>{text}</time>;
}

export default function Blocks({ me }: { me: Me }) {
  const admin = me.role === 'admin';
  const { data, error, loading, reload, updatedAt } = useLoad<BlockList>(() => api<BlockList>('GET', '/blocks'));
  const [target, setTarget] = useState<Target | null>(null);
  const [reason, setReason] = useState('');
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const titleRef = useRef<HTMLHeadingElement>(null);

  // An unblocked row takes the focused button with it; give keyboard users a place to continue from.
  useEffect(() => {
    if ((notice || actionError) && document.activeElement === document.body) titleRef.current?.focus();
  }, [notice, actionError, data]);

  const sessions = data?.revoked_sessions ?? [];
  const locked = data?.locked_users ?? [];

  function ask(t: Target) {
    setReason('');
    setNotice(null);
    setActionError(null);
    setTarget(t);
  }

  async function unblock() {
    if (!target) return;
    const path =
      target.kind === 'session'
        ? `/sessions/${encodeURIComponent(target.ref)}/unblock`
        : `/users/${encodeURIComponent(target.user_id)}/unblock`;
    setBusy(true);
    setNotice(null);
    setActionError(null);
    try {
      await api<void>('POST', path, { reason: reason.trim() });
      setTarget(null);
      setNotice('Unblocked.');
      reload();
    } catch (e) {
      setTarget(null);
      reload();
      if (e instanceof ApiError && e.status === 404) setActionError('This block no longer exists.');
      else if (!unknownOutcome(e)) setActionError(isAdminRefusal(e) ? ADMIN_REQUIRED : `Not saved: ${messageOf(e)}`);
      else setActionError(UNKNOWN_OUTCOME);
    } finally {
      setBusy(false);
    }
  }

  const empty = data !== null && sessions.length === 0 && locked.length === 0;
  const targetName = target?.kind === 'session' ? `session ${target.ref} of user ${target.user_id}` : `user ${target?.user_id ?? ''}`;

  return (
    <section aria-labelledby="blocks-title" className="page">
      <div className="page-head">
        <h1 id="blocks-title" tabIndex={-1} ref={titleRef}>Blocks</h1>
      </div>
      <p className="page-sub">Sessions and users that are shut out right now</p>

      {notice && <p className="banner" role="status">{notice}</p>}
      {actionError && <p className="banner error" role="alert">{actionError}</p>}
      {!admin && <p className="muted">{ADMIN_REQUIRED}</p>}

      {loading && !data && <Skeleton label="Loading blocks..." />}
      {error && !data && <LoadError message="Could not load blocks." onRetry={reload} />}
      <ConnectionLost since={error && data ? (updatedAt ? new Date(updatedAt * 1000).toLocaleTimeString() : 'earlier') : null} />
      {empty && (
        <div className="card empty-state">
          <p>No session or user is shut out. Single refused requests are on the <a href="#/timeline">Timeline</a>.</p>
        </div>
      )}

      {sessions.length > 0 && (
        <div className="card card-table">
          <div className="section-head">
            <h2>Revoked sessions <CountBadge count={sessions.length} /></h2>
          </div>
          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr>
                  <th scope="col">User ID</th>
                  <th scope="col">Reason</th>
                  <th scope="col">Since</th>
                  <th scope="col">Until</th>
                  <th scope="col">Unblock</th>
                </tr>
              </thead>
              <tbody>
                {sessions.map((s) => (
                  <tr key={s.session_ref}>
                    <td className="mono">{s.user_id}</td>
                    <td>{s.reason}</td>
                    <td><Time ts={s.since} /></td>
                    <td><Until ts={s.until} /></td>
                    <td>
                      <button
                        type="button"
                        className="btn"
                        onClick={() => ask({ kind: 'session', ref: s.session_ref, user_id: s.user_id })}
                        disabled={!admin || busy}
                        aria-label={`Unblock session of user ${s.user_id}`}
                      >
                        Unblock
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {locked.length > 0 && (
        <div className="card card-table">
          <div className="section-head">
            <h2>Locked users <CountBadge count={locked.length} /></h2>
          </div>
          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr>
                  <th scope="col">User ID</th>
                  <th scope="col">Reason</th>
                  <th scope="col">Since</th>
                  <th scope="col">Until</th>
                  <th scope="col">Unblock</th>
                </tr>
              </thead>
              <tbody>
                {locked.map((u) => (
                  <tr key={u.user_id}>
                    <td className="mono">{u.user_id}</td>
                    <td>{u.reason}</td>
                    <td><Time ts={u.since} /></td>
                    <td><Until ts={u.until} /></td>
                    <td>
                      <button
                        type="button"
                        className="btn"
                        onClick={() => ask({ kind: 'user', user_id: u.user_id })}
                        disabled={!admin || busy}
                        aria-label={`Unblock user ${u.user_id}`}
                      >
                        Unblock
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
        title={`Unblock ${targetName}?`}
        confirmLabel="Unblock"
        busy={busy}
        disabled={reason.trim() === ''}
        onConfirm={() => void unblock()}
        onCancel={() => setTarget(null)}
      >
        <label className="field">
          <span>Reason (required)</span>
          <textarea value={reason} maxLength={MAX_REASON} required onChange={(e) => setReason(e.target.value)} />
        </label>
      </ConfirmDialog>
    </section>
  );
}
