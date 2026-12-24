import { useState } from 'react';
import { api, ApiError } from '../api';
import { usePoll } from '../usePoll';
import type { IconName, LearningInfo } from '../types';
import { ADMIN_REQUIRED, Time, messageOf, type Me } from './ui';
import { Icon } from './Icon';

const LABEL: Record<string, { icon: IconName; word: string }> = {
  not_trained: { icon: 'empty', word: 'Model: not trained' },
  training: { icon: 'half', word: 'Model: training' },
  ready: { icon: 'filled', word: 'Model: ready' },
};

export default function LearningBadge({ me }: { me: Me }) {
  const admin = me.role === 'admin';
  const { data, error, reload } = usePoll<LearningInfo>(() => api<LearningInfo>('GET', '/learning'), 2000);
  const [open, setOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);

  const status = data?.status;

  async function train() {
    setBusy(true);
    setErr(null);
    try {
      await api('POST', '/learning/train');
      await reload();
    } catch (e) {
      if (e instanceof ApiError && e.status === 403) setErr(ADMIN_REQUIRED);
      else setErr(`Training not started: ${messageOf(e)}`);
      void reload();
    } finally {
      setBusy(false);
    }
  }

  const badge = !error && status ? LABEL[status] : undefined;
  const text = badge ? badge.word : error ? 'Model: unknown' : 'Model: checking';
  const icon = badge ? badge.icon : 'help';
  const counts = data?.counts ?? {};

  return (
    <div className="learning">
      <button type="button" className="btn learning-badge" aria-expanded={open} onClick={() => setOpen((o) => !o)}>
        <Icon name={icon} /> {text}
      </button>

      {open && (
        <section className="card learning-panel" aria-label="Model details">
          {error != null && !data && <p className="banner error" role="alert">{messageOf(error)}</p>}
          {!data && !error && <p className="muted">Model: checking</p>}
          {data && status === 'not_trained' && <p>Not trained yet.</p>}
          {data && (
            <>
              <p>
                Trained: {data.trained_at ? <Time ts={data.trained_at} /> : 'Never'}
              </p>
              <p>
                Data hash: <span className="mono">{data.data_hash ?? 'None'}</span>
              </p>
              {Object.keys(counts).length > 0 && (
                <table className="table">
                  <thead>
                    <tr>
                      <th scope="col">Role</th>
                      <th scope="col">Count</th>
                    </tr>
                  </thead>
                  <tbody>
                    {Object.entries(counts).map(([role, n]) => (
                      <tr key={role}>
                        <td>{role}</td>
                        <td>{n}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
            </>
          )}
          {err && <p className="banner error" role="alert">{err}</p>}
          <div className="dialog-actions">
            {!admin && <span className="muted">{ADMIN_REQUIRED}</span>}
            <button
              type="button"
              className="btn btn-primary"
              onClick={train}
              disabled={!admin || busy || status === 'training' || !data}
            >
              {status === 'training' ? 'Training...' : 'Train'}
            </button>
            <button type="button" className="btn" onClick={() => setOpen(false)}>
              Close
            </button>
          </div>
        </section>
      )}
    </div>
  );
}
