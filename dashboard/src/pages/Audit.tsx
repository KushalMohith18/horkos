import { useState } from 'react';
import { api } from '../api';
import type { AuditList } from '../types';
import { LoadError, Skeleton, Time, messageOf, useLoad, type Me } from './ui';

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
    <section aria-labelledby="audit-title">
      <div className="page-head">
        <h1 id="audit-title">Audit</h1>
      </div>

      {loading && !data && <Skeleton label="Loading audit log..." />}
      {error && !data && <LoadError message="Could not load the audit log." onRetry={reload} />}
      {error && data && (
        <p className="banner error" role="alert">
          Connection lost. Showing data from {updatedAt ? new Date(updatedAt * 1000).toLocaleTimeString() : 'earlier'}.
        </p>
      )}
      {data && items.length === 0 && <p>No audit entries yet.</p>}

      {items.length > 0 && (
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
