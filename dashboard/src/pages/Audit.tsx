import { useState } from 'react';
import { api } from '../api';
import type { AuditList } from '../types';
import { ConnectionLost, LoadError, Skeleton, Time, messageOf, useLoad, type Me } from './ui';
import { BlurText, CountBadge } from '../components/ReactBits';

export default function Audit(_: { me: Me }) {
  const { data, setData, error, loading, reload, updatedAt } = useLoad<AuditList>(() =>
    api<AuditList>('GET', '/audit?limit=50'),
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
        `/audit?limit=50&before=${encodeURIComponent(String(data.next))}`,
      );
      setData({ items: [...data.items, ...more.items], next: more.next });
    } catch (e) {
      setOlderError(`Could not load older entries: ${messageOf(e)}`);
    } finally {
      setOlderBusy(false);
    }
  }

  return (
    <section aria-labelledby="audit-title" className="page">
      <div className="page-head">
        <h1 id="audit-title"><BlurText text="Audit" /></h1>
        {items.length > 0 && <CountBadge count={items.length} label={`${items.length} entries shown`} />}
      </div>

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
                <th scope="col">Action</th>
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
                  <td>{it.action}</td>
                  <td className="mono">{it.target}</td>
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
    </section>
  );
}
