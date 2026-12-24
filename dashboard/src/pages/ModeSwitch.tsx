import { useId, useState } from 'react';
import { api, ApiError } from '../api';
import { usePoll } from '../usePoll';
import type { Settings } from '../types';
import { ADMIN_REQUIRED, ConfirmDialog, messageOf, type Me } from './ui';

type Mode = 'alert' | 'block';

export default function ModeSwitch({ me }: { me: Me }) {
  const admin = me.role === 'admin';
  const group = useId();
  // Polled so that Block unlocks once the rules are approved.
  const { data, error, reload } = usePoll<Settings>(() => api<Settings>('GET', '/settings'), 2000);
  const [pending, setPending] = useState<Mode | null>(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);

  const mode = data?.mode;
  const known = data !== null && error === null;
  const blockDisabled = !admin || !known || !data?.all_approved;

  async function apply() {
    if (!pending) return;
    setBusy(true);
    setErr(null);
    try {
      // The new mode is shown only after the server confirms it.
      await api<Settings>('PUT', '/settings/mode', { mode: pending });
      await reload();
    } catch (e) {
      if (e instanceof ApiError && e.status === 409) setErr('Approve every access rule first.');
      else if (e instanceof ApiError && e.status === 403) setErr(ADMIN_REQUIRED);
      else setErr(`Not saved: ${messageOf(e)}`);
      void reload();
    } finally {
      setBusy(false);
      setPending(null);
    }
  }

  const statusText = error ? 'Mode: unknown' : !data ? 'Mode: checking' : mode ? `Mode: ${mode}` : 'Mode: not published';

  return (
    <div className="mode-switch">
      <fieldset className="mode-group">
        <legend>{statusText}</legend>
        <label className="check">
          <input
            type="radio"
            name={group}
            value="alert"
            checked={mode === 'alert'}
            disabled={!admin || !known}
            onChange={() => setPending('alert')}
          />{' '}
          Alert
        </label>
        <label className="check">
          <input
            type="radio"
            name={group}
            value="block"
            checked={mode === 'block'}
            disabled={blockDisabled}
            onChange={() => setPending('block')}
          />{' '}
          Block
        </label>
      </fieldset>

      {!admin && <p className="muted">{ADMIN_REQUIRED}</p>}
      {admin && known && !data.all_approved && <p className="muted">Approve every access rule first.</p>}
      {err && (
        <p className="banner error" role="alert">
          {err}
        </p>
      )}
      <ConfirmDialog
        open={pending !== null}
        title={pending === 'block' ? 'Switch to Block?' : 'Switch to Alert?'}
        confirmLabel={pending === 'block' ? 'Switch to Block' : 'Switch to Alert'}
        danger={pending === 'block'}
        busy={busy}
        onConfirm={apply}
        onCancel={() => setPending(null)}
      >
        {pending === 'block' ? (
          <p>Matching requests will be refused for all users of {me.company}.</p>
        ) : (
          <p>
            Detections will be logged but forwarded. Only token, one-time code limit, coupon, payment,
            manual revoke or lock, bad request and check-failure protections still refuse requests.
          </p>
        )}
      </ConfirmDialog>
    </div>
  );
}
