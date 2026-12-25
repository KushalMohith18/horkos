import { useState } from 'react';
import { api } from '../api';
import { LoadError, UNKNOWN_OUTCOME, unknownOutcome, useLoad, writeError } from './ui';

// Ticket #47, open item 1. API owner only: names a company, then maps or marks its unmapped path IDs.
// Contract: docs/contracts.md section 11, GET /identifiers?company= and PUT /identifiers/{name}.
interface Resolution {
  path_ids: { operation: string; name: string }[];
}
// Built-in record types (docs/contracts.md section 11, PUT /identifiers).
// shortcut: built-in types only; a company's own type names need the API until the UI lists them.
const RECORD_TYPES = ['user', 'order', 'invoice', 'account', 'card', 'payment'];

export default function PathIds() {
  // The owner has no company of its own: it names one, then reads and maps that company's path IDs (fresh code, audited).
  const companies = useLoad<string[]>(() =>
    api<{ items: { company: string | null }[] }>('GET', '/accounts').then((r) => [...new Set(r.items.map((a) => a.company).filter((c): c is string => !!c))]),
  );
  const [company, setCompany] = useState('');
  const [owned, setOwned] = useState<Resolution | null>(null);
  const [types, setTypes] = useState<Record<string, string>>({});
  const [idBusy, setIdBusy] = useState(false);
  const [idError, setIdError] = useState<string | null>(null);
  const [idNotice, setIdNotice] = useState<string | null>(null);
  const unmappedNames = [...new Set((owned?.path_ids ?? []).map((p) => p.name))];

  async function readCompany(name: string) {
    setOwned(await api<Resolution>('GET', `/identifiers?company=${encodeURIComponent(name)}`));
  }

  async function chooseCompany(name: string) {
    setCompany(name);
    setOwned(null);
    setTypes({});
    setIdError(null);
    setIdNotice(null);
    if (!name) return;
    setIdBusy(true);
    try {
      await readCompany(name);
    } catch (e) {
      setIdError(writeError(e, 'Not loaded'));
    } finally {
      setIdBusy(false);
    }
  }

  async function mapName(name: string, change: { type: string } | { unowned: true }) {
    setIdBusy(true);
    setIdError(null);
    setIdNotice(null);
    try {
      await api('PUT', `/identifiers/${encodeURIComponent(name)}`, { company, ...change });
    } catch (e) {
      // A lost answer may have changed the mapping: the list is read again below either way.
      setIdError(unknownOutcome(e) ? UNKNOWN_OUTCOME : writeError(e, 'Not saved'));
      await readCompany(company).catch(() => undefined);
      setIdBusy(false);
      return;
    }
    setIdNotice(`${name} saved. Rows that use it need approval again.`);
    await readCompany(company).catch(() => setIdError('Saved, but the list could not be reloaded. Reload the page.'));
    setIdBusy(false);
  }

  return (
    <section className="card" aria-labelledby="path-ids-title">
      <h2 id="path-ids-title" className="card-section-title">Path IDs</h2>
      {companies.error && !companies.data && <LoadError message="Could not load companies." onRetry={companies.reload} />}
      <label className="field">
        <span>Company</span>
        <select value={company} onChange={(ev) => void chooseCompany(ev.target.value)} disabled={idBusy || !companies.data}>
          <option value="">Choose a company</option>
          {(companies.data ?? []).map((c) => <option key={c} value={c}>{c}</option>)}
        </select>
      </label>
      {idNotice && <p className="banner" role="status">{idNotice}</p>}
      {idError && <p className="banner error" role="alert">{idError}</p>}
      {company && unmappedNames.length > 0 && <p className="muted">Map every path ID first.</p>}
      {company && unmappedNames.length > 0 && (
        <div className="path-id-list">
          {unmappedNames.map((name) => (
            <div key={name} className="path-id-row">
              <span className="mono">{name}</span>
              <select aria-label={`Record type for ${name}`} value={types[name] ?? ''} disabled={idBusy}
                onChange={(ev) => setTypes((prev) => ({ ...prev, [name]: ev.target.value }))}>
                <option value="">Choose a type</option>
                {RECORD_TYPES.map((t) => <option key={t} value={t}>{t}</option>)}
              </select>
              <button type="button" className="btn" aria-label={`Map ${name}`} disabled={idBusy || !types[name]}
                onClick={() => void mapName(name, { type: types[name] })}>Map</button>
              <button type="button" className="btn" aria-label={`Mark ${name} not owned`} disabled={idBusy}
                onClick={() => void mapName(name, { unowned: true })}>Mark not owned</button>
            </div>
          ))}
        </div>
      )}
    </section>
  );
}
