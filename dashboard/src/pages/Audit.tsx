import { useState } from 'react';
import { api } from '../api';
import type { AuditList, EventList } from '../types';
import Drawer, { DecisionTag, Reasons } from './Drawer';
import { ConnectionLost, LoadError, Skeleton, Time, messageOf, useLoad, type Me } from './ui';
import { CountBadge } from '../components/ReactBits';

interface Revocation {
  session_ref?: string;
  user_id: string;
  reason: string;
  created_by: string;
  since: number;
  until: number;
  lifted_at: number | null;
}
interface History {
  revoked_sessions: Revocation[];
  locked_users: Revocation[];
}

// Plain labels for known actions; an unknown name shows as it is.
const ACTION_LABELS: Record<string, string> = {
  'request.block': 'Request blocked',
  'session.auto_revoke': 'Session revoked by the gateway',
  'session.revoke': 'Session revoked by an admin',
  'session.unblock': 'Session unblocked',
  'user.unblock': 'User unblocked',
  'claim.release': 'Claim released',
  'event.feedback': 'Event feedback recorded',
  'access_rule.approve': 'Access rules approved',
  'access_rule.approve.refused': 'Access rule approval refused',
  'access_rule.edit': 'Access rule edited',
  'access_rule.edit.refused': 'Access rule edit refused',
  'access_rule.simulate': 'Access rule simulated',
  'account.created': 'Account created',
  'account.role_changed': 'Account role changed',
  'auth.login': 'Signed in',
  'auth.login_failed': 'Sign-in failed',
  'auth.logout': 'Signed out',
  'auth.password_changed': 'Password changed',
  'auth.password_change_failed': 'Password change failed',
  'auth.recovery_code_used': 'Recovery code used',
  'auth.step_up': 'Fresh code accepted',
  'auth.step_up_failed': 'Fresh code refused',
  'compliance.export': 'Compliance export',
  'discovery.scan': 'Discovery scan',
  'identifier.map': 'Path ID mapped',
  'identifier.read': 'Path IDs read',
  'ownership.import': 'Ownership imported',
  'share.create': 'Record shared',
  'share.create.refused': 'Share refused',
  'share.create.aborted': 'Share not completed',
  'share.withdraw': 'Share withdrawn',
  'share.withdraw.refused': 'Share withdrawal refused',
  'share.withdraw.aborted': 'Share withdrawal not completed',
  'spec.upload': 'Specification uploaded',
  'spec.publish': 'Specification published',
  'spec.publish.refused': 'Specification publish refused',
  'spec.publish.failed': 'Specification publish failed',
};

export default function Audit({ me }: { me: Me }) {
  const [view, setView] = useState<'refused' | 'admin'>('refused');
  const [selected, setSelected] = useState<string | null>(null);
  return (
    <section aria-labelledby="audit-title" className="page">
      <div className="page-head">
        <h1 id="audit-title">Audit</h1>
      </div>
      <p className="page-sub">Refused requests and administrator actions</p>
      <div className="toolbar" role="group" aria-label="Audit view">
        <button type="button" className="btn" aria-pressed={view === 'refused'} onClick={() => setView('refused')}>
          Refused requests
        </button>
        <button type="button" className="btn" aria-pressed={view === 'admin'} onClick={() => setView('admin')}>
          Administrator actions
        </button>
      </div>
      {view === 'refused' ? <Refusals onView={setSelected} /> : <AdminActions onView={setSelected} />}
      {selected && <Drawer key={selected} id={selected} me={me} onClose={() => setSelected(null)} />}
    </section>
  );
}

// Revocations and locks, lifted and expired ones too: /blocks alone shows only what is still in force.
function RevocationHistory() {
  const { data, error, reload } = useLoad<History>(() => api<History>('GET', '/blocks?history=true'));
  if (error && !data) return <LoadError message="Could not load revocations and locks." onRetry={reload} />;
  if (!data) return <Skeleton label="Loading revocations and locks..." />;
  const rows = [
    ...(data.revoked_sessions ?? []).map((r) => ({ ...r, what: 'Session revoked', key: `s-${r.session_ref}-${r.since}` })),
    ...(data.locked_users ?? []).map((r) => ({ ...r, what: 'User locked', key: `u-${r.user_id}-${r.since}` })),
  ].sort((a, b) => b.since - a.since);
  return (
    <div className="card card-table">
      <div className="section-head">
        <h2>Session revocations and user locks</h2>
      </div>
      {rows.length === 0 ? (
        <p>No session has been revoked and no user locked.</p>
      ) : (
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                {['Time', 'What', 'User', 'Reason', 'By', 'Until'].map((h) => <th key={h} scope="col">{h}</th>)}
              </tr>
            </thead>
            <tbody>
              {rows.map((r) => (
                <tr key={r.key}>
                  <td><Time ts={r.since} /></td>
                  <td>{r.what}</td>
                  <td className="mono">{r.user_id}</td>
                  <td>{r.reason}</td>
                  <td>{r.created_by}</td>
                  <td>{r.lifted_at ? <>Lifted <Time ts={r.lifted_at} /></> : <Time ts={r.until} />}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

// Read from the stored security events, not the hash chain: one row per refused request.
function Refusals({ onView }: { onView: (id: string) => void }) {
  const path = '/events?decision=refused&group=false&limit=50';
  const { data, setData, error, reload, updatedAt } = useLoad<EventList>(() => api<EventList>('GET', path));
  const [busy, setBusy] = useState(false);
  const [olderError, setOlderError] = useState<string | null>(null);

  async function loadOlder() {
    if (!data?.next) return;
    setBusy(true);
    setOlderError(null);
    try {
      const more = await api<EventList>('GET', `${path}&before=${encodeURIComponent(data.next)}`);
      setData({ items: [...data.items, ...more.items], next: more.next });
    } catch (e) {
      setOlderError(`Could not load older entries: ${messageOf(e)}`);
    } finally {
      setBusy(false);
    }
  }

  return (
    <>
      <RevocationHistory />
      {error && !data && <LoadError message="Could not load refused requests." onRetry={reload} />}
      <ConnectionLost since={error && data ? (updatedAt ? new Date(updatedAt * 1000).toLocaleTimeString() : 'earlier') : null} />
      {!data && !error && <Skeleton label="Loading refused requests..." />}
      {data && (
        <div className="card card-table">
          <div className="section-head">
            <h2>Refused requests</h2>
          </div>
          {data.items.length === 0 ? (
            <p>No request has been refused.</p>
          ) : (
            <div className="table-wrap">
              <table className="table">
                <thead>
                  <tr>
                    {['Time', 'Decision', 'User', 'Operation', 'Object ID', 'Reason', 'Status', 'Event'].map((h) => (
                      <th key={h} scope="col">{h}</th>
                    ))}
                  </tr>
                </thead>
                <tbody>
                  {data.items.map((e) => (
                    <tr key={e.id}>
                      <td><Time ts={e.ts} /></td>
                      <td><DecisionTag decision={e.decision} /></td>
                      <td className="mono">{e.user_id ?? '\u2014'}</td>
                      <td className="mono">{e.operation}</td>
                      <td className="mono">{e.object_id ?? '\u2014'}</td>
                      <td><Reasons codes={e.reasons} messages={e.messages} /></td>
                      <td>{e.status ?? '\u2014'}</td>
                      <td>
                        <button type="button" className="btn" onClick={() => onView(e.id)} aria-label={`View event ${e.operation} by ${e.user_id ?? 'unknown user'}`}>
                          View event
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}
      {olderError && <p className="banner error" role="alert">{olderError}</p>}
      {data?.next && (
        <div className="toolbar">
          <button type="button" className="btn" onClick={loadOlder} disabled={busy}>
            {busy ? 'Loading...' : 'Load older'}
          </button>
        </div>
      )}
    </>
  );
}

function AdminActions({ onView }: { onView: (id: string) => void }) {
  const { data, setData, error, loading, reload, updatedAt } = useLoad<AuditList>(() =>
    api<AuditList>('GET', '/audit?limit=50&gateway=false'),
  );
  const [olderBusy, setOlderBusy] = useState(false);
  const [olderError, setOlderError] = useState<string | null>(null);

  const items = data?.items ?? [];

  async function loadOlder() {
    if (!data || data.next == null) return;
    setOlderBusy(true);
    setOlderError(null);
    try {
      const more = await api<AuditList>(
        'GET',
        `/audit?limit=50&gateway=false&before=${encodeURIComponent(String(data.next))}`,
      );
      setData({ items: [...data.items, ...more.items], next: more.next });
    } catch (e) {
      setOlderError(`Could not load older entries: ${messageOf(e)}`);
    } finally {
      setOlderBusy(false);
    }
  }

  return (
    <>
      {items.length > 0 && <CountBadge count={items.length} label={`${items.length} entries shown`} />}
      {loading && !data && <Skeleton label="Loading audit log..." />}
      {error && !data && <LoadError message="Could not load the audit log." onRetry={reload} />}
      <ConnectionLost since={error && data ? (updatedAt ? new Date(updatedAt * 1000).toLocaleTimeString() : 'earlier') : null} />
      {data && items.length === 0 && <div className="card empty-state"><p>No audit entries yet.</p></div>}

      {items.length > 0 && (
        <div className="card card-table">
          <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th scope="col">Time</th>
                <th scope="col">Actor</th>
                <th scope="col">What happened</th>
                <th scope="col">Target</th>
                <th scope="col">Detail</th>
              </tr>
            </thead>
            <tbody>
              {items.map((it, i) => (
                <tr key={`${it.ts}-${i}`}>
                  <td>
                    <Time ts={it.ts} />
                  </td>
                  <td>{it.actor}</td>
                  <td>
                    {ACTION_LABELS[it.action] ? (
                      <>
                        {ACTION_LABELS[it.action]} <span className="mono muted">{it.action}</span>
                      </>
                    ) : (
                      it.action
                    )}
                  </td>
                  <td className="mono">
                    {it.target}
                    {it.target.startsWith('event:') && (
                      <>
                        {' '}
                        <button type="button" className="btn" onClick={() => onView(it.target.slice('event:'.length))}>
                          View event
                        </button>
                      </>
                    )}
                  </td>
                  <td>{it.detail}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        </div>
      )}

      {olderError && (
        <p className="banner error" role="alert">
          {olderError}
        </p>
      )}
      {data && data.next != null && (
        <div className="toolbar">
          <button type="button" className="btn" onClick={loadOlder} disabled={olderBusy}>
            {olderBusy ? 'Loading...' : 'Load older'}
          </button>
        </div>
      )}
    </>
  );
}
