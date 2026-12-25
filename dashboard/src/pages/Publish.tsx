import { useEffect, useId, useState, type ChangeEvent } from 'react';
import { api, ApiError } from '../api';
import { UNKNOWN_OUTCOME, isAdminRefusal, unknownOutcome, writeError, type Me } from './ui';
import PathIds from './PathIds';
import { CountBadge } from '../components/ReactBits';
import { Icon } from './Icon';

// docs/contracts.md section 11 (/specs, /specs/publish). API owner only, with a fresh code.
// The server names the lines that need a tick only in the 422 answer to a publish: "confirm: a, b".
interface SpecUpload {
  added: string[];
  changed: string[];
  removed: string[];
  version: number;
}

const MAX_SPEC_BYTES = 1024 * 1024;
const CONFIRM_PREFIX = 'confirm: ';

export default function Publish({ me }: { me: Me }) {
  const owner = me.role === 'api_owner';
  const [draft, setDraft] = useState<SpecUpload | null>(null);
  const [lines, setLines] = useState<string[]>([]);
  const [checked, setChecked] = useState<Set<string>>(new Set());
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const fileId = useId();

  // A new draft starts with nothing ticked and no line asked for yet.
  useEffect(() => {
    setChecked(new Set());
    setLines([]);
  }, [draft]);

  const allTicked = lines.every((l) => checked.has(l));

  async function upload(ev: ChangeEvent<HTMLInputElement>) {
    const file = ev.target.files?.[0];
    ev.target.value = '';
    setNotice(null);
    setActionError(null);
    if (!file) return;
    if (!/\.(json|ya?ml)$/i.test(file.name)) {
      setActionError('Specification rejected: use a .json, .yaml or .yml file. Nothing changed.');
      return;
    }
    if (file.size > MAX_SPEC_BYTES) {
      setActionError('Specification rejected: the file is larger than 1 MB. Nothing changed.');
      return;
    }
    const form = new FormData();
    form.append('file', file);
    setBusy(true);
    try {
      setDraft(await api<SpecUpload>('POST', '/specs', form));
      setNotice('Draft only. Nothing changes until you publish.');
    } catch (e) {
      setActionError(isAdminRefusal(e) ? 'API owner role required' : writeError(e, 'Specification rejected'));
    } finally {
      setBusy(false);
    }
  }

  async function publish() {
    if (!draft) return;
    setBusy(true);
    setNotice(null);
    setActionError(null);
    try {
      await api<{ published: boolean; version: number }>('POST', '/specs/publish', {
        version: draft.version,
        confirm: lines.filter((l) => checked.has(l)), // in the server's order
      });
      setNotice(`Published version ${draft.version}.`);
      setDraft(null);
    } catch (e) {
      if (e instanceof ApiError && e.status === 422 && e.message.startsWith(CONFIRM_PREFIX)) {
        // Refused before anything changed: show the lines it needs, the draft stays.
        setLines(e.message.slice(CONFIRM_PREFIX.length).split(', '));
        setChecked(new Set());
        setActionError('Tick each change below, then publish again. Nothing changed.');
      } else if (unknownOutcome(e)) {
        // A lost answer may have published: say so, and do not claim a refusal.
        setActionError(UNKNOWN_OUTCOME);
      } else {
        // A stale or refused draft stays visible; the server's reason is shown as it is.
        setActionError(writeError(e, 'Not published'));
      }
    } finally {
      setBusy(false);
    }
  }

  function toggle(line: string) {
    setChecked((prev) => {
      const next = new Set(prev);
      if (next.has(line)) next.delete(line);
      else next.add(line);
      return next;
    });
  }

  return (
    <section aria-labelledby="publish-title" className="page">
      <div className="page-head">
        <h1 id="publish-title" tabIndex={-1}>Specification</h1>
      </div>
      <p className="page-sub">Upload the API specification and map its path IDs</p>

      {notice && <p className="banner" role="status">{notice}</p>}
      {actionError && <p className="banner error" role="alert">{actionError}</p>}

      {!owner && <p className="muted">API owner role required</p>}

      {owner && <PathIds />}

      {owner && (
        <section className="card" aria-labelledby={`${fileId}-title`}>
          <h2 id={`${fileId}-title`} className="card-section-title">Upload specification</h2>
          <label className="field" htmlFor={fileId}>
            <span>.json, .yaml or .yml, max 1 MB</span>
            <input id={fileId} type="file" accept=".json,.yaml,.yml" onChange={(ev) => void upload(ev)} disabled={busy} />
          </label>
        </section>
      )}

      {draft && (
        <section className="card" aria-labelledby="publish-diff">
          <h2 id="publish-diff" className="card-section-title">Draft version {draft.version}</h2>
          <div className="diff-summary" aria-hidden="true">
            <span>Added <CountBadge count={draft.added.length} /></span>
            <span>Changed <CountBadge count={draft.changed.length} /></span>
            <span>Removed <CountBadge count={draft.removed.length} /></span>
          </div>
          <p className="sr-only">Added {draft.added.length}, changed {draft.changed.length}, removed {draft.removed.length}.</p>
          <ul className="diff-list">
            {draft.added.map((op) => (
              <li key={`a${op}`}><span className="status status-new"><Icon name="plus" /> Added</span> <span className="mono">{op}</span></li>
            ))}
            {draft.changed.map((op) => (
              <li key={`c${op}`}><span className="status status-changed"><Icon name="tilde" /> Changed</span> <span className="mono">{op}</span></li>
            ))}
            {draft.removed.map((op) => (
              <li key={`r${op}`}><span className="status status-removed"><Icon name="minus" /> Removed</span> <span className="mono">{op}</span></li>
            ))}
          </ul>
        </section>
      )}

      {draft && lines.length > 0 && (
        <section className="card" aria-labelledby="publish-lines">
          <h2 id="publish-lines" className="card-section-title">Confirm each change</h2>
          <p className="muted">Each newly public operation and each removed record check needs its own tick.</p>
          <div className="path-id-list">
            {lines.map((line) => (
              <label key={line} className="check path-id-row">
                <input type="checkbox" checked={checked.has(line)} onChange={() => toggle(line)} disabled={busy} />
                <span className="mono">{line}</span>
              </label>
            ))}
          </div>
        </section>
      )}

      {/* After the ticks, so reading and tab order reach every confirmation before Publish. */}
      {draft && (
        <div className="form-actions">
          <button type="button" className="btn btn-primary" onClick={() => void publish()}
            disabled={!owner || busy || !allTicked}>
            {busy ? 'Saving...' : 'Publish'}
          </button>
        </div>
      )}
    </section>
  );
}
