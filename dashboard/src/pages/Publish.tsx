import { useEffect, useId, useRef, useState, type ChangeEvent } from 'react';
import { api } from '../api';
import { LoadError, Skeleton, UNKNOWN_OUTCOME, isAdminRefusal, unknownOutcome, useLoad, writeError, type Me } from './ui';

// docs/contracts.md section 11 (/specs, /specs/publish, /identifiers). API owner only, with a fresh code.
// shortcut: confirm_lines is assumed on the POST /specs answer (not in contracts.md yet); a missing list
// makes the publish send no confirmations, and the server then refuses it and names what is missing.
interface SpecUpload {
  added: string[];
  changed: string[];
  removed: string[];
  version: number;
  confirm_lines?: string[];
}
interface IdentifierList {
  path_ids: { operation: string; name: string }[];
}

const MAX_SPEC_BYTES = 1024 * 1024;
const TYPE_RE = /^[a-z][a-z0-9_]{0,30}$/;
const COMPANY_RE = /^[A-Za-z0-9_-]{1,64}$/;

export default function Publish({ me }: { me: Me }) {
  const owner = me.role === 'api_owner';
  const [draft, setDraft] = useState<SpecUpload | null>(null);
  const [checked, setChecked] = useState<Set<string>>(new Set());
  // Uncontrolled on purpose: the value is read when a mapping is sent.
  const companyRef = useRef<HTMLInputElement>(null);
  const [types, setTypes] = useState<Record<string, string>>({});
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const fileId = useId();
  const companyId = useId();

  // Unmapped path IDs are read only for the API owner: the request is not sent to anyone else.
  const ids = useLoad<IdentifierList | null>(async () => (owner ? api<IdentifierList>('GET', '/identifiers') : null));
  const unmapped = ids.data?.path_ids ?? [];

  // A new draft starts with nothing ticked.
  useEffect(() => setChecked(new Set()), [draft]);

  const lines = draft?.confirm_lines ?? [];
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
      // A lost answer may have published: say so, and do not claim a refusal. Refusals change nothing.
      if (unknownOutcome(e)) setActionError(UNKNOWN_OUTCOME);
      else setActionError(writeError(e, 'Not published'));
      // A stale or refused draft stays visible; the server's reason is shown as it is.
      ids.reload();
    } finally {
      setBusy(false);
    }
  }

  async function mapName(name: string, unowned: boolean) {
    const type = (types[name] ?? '').trim();
    const cname = (companyRef.current?.value ?? '').trim();
    if (!COMPANY_RE.test(cname)) {
      setActionError('Company: give the company name first.');
      return;
    }
    if (!unowned && !TYPE_RE.test(type)) {
      setActionError('Record type: lowercase letters, digits and underscores, starting with a letter.');
      return;
    }
    setBusy(true);
    setNotice(null);
    setActionError(null);
    try {
      await api<{ name: string; type: string | null }>(
        'PUT',
        `/identifiers/${encodeURIComponent(name)}`,
        unowned ? { company: cname, unowned: true } : { company: cname, type },
      );
      setNotice(`Mapped ${name} for ${cname}. Publish again to check.`);
    } catch (e) {
      setActionError(unknownOutcome(e) ? UNKNOWN_OUTCOME : writeError(e, 'Not mapped'));
    } finally {
      setBusy(false);
      ids.reload();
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
    <section aria-labelledby="publish-title">
      <div className="page-head">
        <h1 id="publish-title" tabIndex={-1}>Specification</h1>
      </div>

      {notice && <p className="banner" role="status">{notice}</p>}
      {actionError && <p className="banner error" role="alert">{actionError}</p>}

      {!owner && <p className="muted">API owner role required</p>}

      {owner && (
        <section className="card edit-form" aria-labelledby={`${fileId}-title`}>
          <h2 id={`${fileId}-title`}>Upload specification</h2>
          <label className="field" htmlFor={fileId}>
            <span>.json, .yaml or .yml, max 1 MB</span>
            <input id={fileId} type="file" accept=".json,.yaml,.yml" onChange={(ev) => void upload(ev)} disabled={busy} />
          </label>
        </section>
      )}

      {draft && (
        <section className="card" aria-labelledby="publish-diff">
          <h2 id="publish-diff">Draft version {draft.version}</h2>
          <p>Added {draft.added.length}, changed {draft.changed.length}, removed {draft.removed.length}.</p>
          <ul>
            {draft.added.map((op) => <li key={`a${op}`}>Added <span className="mono">{op}</span></li>)}
            {draft.changed.map((op) => <li key={`c${op}`}>Changed <span className="mono">{op}</span></li>)}
            {draft.removed.map((op) => <li key={`r${op}`}>Removed <span className="mono">{op}</span></li>)}
          </ul>
        </section>
      )}

      {draft && lines.length > 0 && (
        <section className="card" aria-labelledby="publish-lines">
          <h2 id="publish-lines">Confirm each change</h2>
          <p>Each newly public operation and each removed record check needs its own tick.</p>
          {lines.map((line) => (
            <label key={line} className="check">
              <input type="checkbox" checked={checked.has(line)} onChange={() => toggle(line)} disabled={busy} />
              <span className="mono">{line}</span>
            </label>
          ))}
        </section>
      )}

      {owner && (ids.loading && !ids.data) && <Skeleton label="Loading path IDs..." />}
      {owner && ids.error && !ids.data && <LoadError message="Could not load path IDs." onRetry={ids.reload} />}

      {owner && unmapped.length > 0 && (
        <section className="card" aria-labelledby="publish-unmapped">
          <h2 id="publish-unmapped">Unmapped path IDs</h2>
          <p>Choose a record type, or mark the ID not owned. Publish stays disabled until each is resolved.</p>
          <label className="field" htmlFor={companyId}>
            <span>Company</span>
            <input id={companyId} ref={companyRef} type="text" autoComplete="off" disabled={busy} />
          </label>
          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr>
                  <th scope="col">Path ID</th>
                  <th scope="col">Operation</th>
                  <th scope="col">Record type</th>
                  <th scope="col">Action</th>
                </tr>
              </thead>
              <tbody>
                {unmapped.map((row) => (
                  <tr key={`${row.operation}:${row.name}`}>
                    <td className="mono">{row.name}</td>
                    <td className="mono">{row.operation}</td>
                    <td>
                      <input type="text" aria-label={`Record type for ${row.name}`} value={types[row.name] ?? ''}
                        onChange={(ev) => setTypes({ ...types, [row.name]: ev.target.value })} disabled={busy} />
                    </td>
                    <td>
                      <button type="button" className="btn" aria-label={`Map ${row.name} to record type`} onClick={() => void mapName(row.name, false)} disabled={busy}>
                        Map
                      </button>{' '}
                      <button type="button" className="btn" aria-label={`Not owned ${row.name}`} onClick={() => void mapName(row.name, true)} disabled={busy}>
                        Not owned
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </section>
      )}

      {draft && (
        <button type="button" className="btn btn-primary" onClick={() => void publish()}
          disabled={!owner || busy || unmapped.length > 0 || !allTicked}>
          {busy ? 'Saving...' : 'Publish'}
        </button>
      )}
    </section>
  );
}
