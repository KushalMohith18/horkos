import { useId, useState, type ChangeEvent } from 'react';
import { api } from '../api';
import { UNKNOWN_OUTCOME, isAdminRefusal, unknownOutcome, writeError, type Me } from './ui';

// docs/contracts.md section 11 (/ownership/import). API owner only, with a fresh code. A preview writes nothing.
// File format: docs/contracts.md section 11. CSV, header row, quoted fields allowed (one line per row).
export interface AccountRow {
  email: string;
  user_id: string;
  company: string;
}
export interface ObjectRow {
  type: string;
  id: string;
  owner: string;
  company: string;
}
interface ImportResult {
  imported: number;
  rejected: { row: Record<string, unknown>; reason: string }[];
}

const MAX_BYTES = 1024 * 1024;
const USER_FIELDS = ['email', 'user_id', 'company'];
const OWNER_FIELDS = ['type', 'id', 'owner', 'company'];

// One field and the comma or line end after it: quoted with "" for a quote, or bare without any quote.
// The two forms start differently and share no whitespace run, so a bad line fails in linear time.
const CSV_FIELD = /(?:[ \t]*"((?:[^"]|"")*)"[ \t]*|([^",]*))(,|$)/y;

// Null for a stray or unclosed quote: the line cannot be split as written.
function splitLine(line: string): string[] | null {
  const cells: string[] = [];
  CSV_FIELD.lastIndex = 0;
  for (;;) {
    const m = CSV_FIELD.exec(line);
    if (!m) return null;
    cells.push(m[1] === undefined ? m[2].trim() : m[1].replace(/""/g, '"'));
    if (!m[3]) return cells;
  }
}

// Reads a CSV file with a header row. Only the named fields are kept; anything else is refused before it is sent.
async function readRows<T extends object>(file: File | undefined, fields: string[], label: string): Promise<T[] | string> {
  if (!file) return `${label}: choose a file.`;
  if (file.size > MAX_BYTES) return `${label}: the file is larger than 1 MB.`;
  const lines = (await file.text()).split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
  if (lines.length < 2) return `${label}: needs a header row and at least one row.`;
  const badQuote = (n: number) => `${label}: line ${n} has a stray or unclosed quote.`;
  const header = splitLine(lines[0]);
  if (!header) return badQuote(1);
  if (fields.some((f) => !header.includes(f))) return `${label}: the header must contain ${fields.join(', ')}.`;
  const rows: T[] = [];
  for (let i = 1; i < lines.length; i++) {
    const cells = splitLine(lines[i]);
    if (!cells) return badQuote(i + 1);
    if (cells.length !== header.length) return `${label}: line ${i + 1} has ${cells.length} values, expected ${header.length}.`;
    rows.push(Object.fromEntries(fields.map((f) => [f, cells[header.indexOf(f)]])) as unknown as T);
  }
  return rows;
}

function describeRow(row: Record<string, unknown>): string {
  if (typeof row.email === 'string') return row.email;
  return `${String(row.type ?? '')} ${String(row.id ?? '')}`.trim() || 'row';
}

function RejectedRows({ rows }: { rows: ImportResult['rejected'] }) {
  if (rows.length === 0) return null;
  return (
    <div className="table-wrap">
      <table className="table">
        <thead>
          <tr>
            <th scope="col">Row</th>
            <th scope="col">Reason</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((r, i) => (
            <tr key={i}>
              <td className="mono">{describeRow(r.row)}</td>
              <td>{r.reason}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export default function Import({ me }: { me: Me }) {
  const owner = me.role === 'api_owner';
  const [accounts, setAccounts] = useState<AccountRow[] | null>(null);
  const [objects, setObjects] = useState<ObjectRow[] | null>(null);
  const [usersName, setUsersName] = useState('');
  const [ownersName, setOwnersName] = useState('');
  // One error per file, so choosing a valid file does not hide the other file's refusal.
  const [usersError, setUsersError] = useState<string | null>(null);
  const [ownersError, setOwnersError] = useState<string | null>(null);
  // The body the last preview ran on. Import is allowed only while the files still give this exact body.
  const [previewed, setPreviewed] = useState<string | null>(null);
  const [preview, setPreview] = useState<ImportResult | null>(null);
  // The real import's result: rows can be claimed between preview and import, so the rejections stay visible.
  const [imported, setImported] = useState<ImportResult | null>(null);
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const usersId = useId();
  const ownersId = useId();

  const body = accounts && objects ? JSON.stringify({ objects, accounts }) : null;
  const canImport = owner && body !== null && body === previewed && preview !== null && preview.imported > 0;

  async function pick(ev: ChangeEvent<HTMLInputElement>, kind: 'users' | 'owners') {
    const file = ev.target.files?.[0];
    setPreviewed(null);
    setPreview(null);
    setImported(null);
    setNotice(null);
    setActionError(null);
    if (kind === 'users') {
      setUsersName(file?.name ?? '');
      const rows = await readRows<AccountRow>(file, USER_FIELDS, 'Users file');
      if (typeof rows === 'string') {
        setAccounts(null);
        setUsersError(rows);
      } else {
        setAccounts(rows);
        setUsersError(null);
      }
    } else {
      setOwnersName(file?.name ?? '');
      const rows = await readRows<ObjectRow>(file, OWNER_FIELDS, 'Owners file');
      if (typeof rows === 'string') {
        setObjects(null);
        setOwnersError(rows);
      } else {
        setObjects(rows);
        setOwnersError(null);
      }
    }
  }

  async function runPreview() {
    if (!body) return;
    setBusy(true);
    setNotice(null);
    setActionError(null);
    try {
      const result = await api<ImportResult>('POST', '/ownership/import?dry_run=1', JSON.parse(body));
      setPreview(result);
      setPreviewed(body);
    } catch (e) {
      setPreview(null);
      setPreviewed(null);
      setActionError(isAdminRefusal(e) ? 'API owner role required' : writeError(e, 'Preview failed'));
    } finally {
      setBusy(false);
    }
  }

  async function runImport() {
    if (!body || !canImport) return;
    setBusy(true);
    setActionError(null);
    try {
      const result = await api<ImportResult>('POST', '/ownership/import', JSON.parse(body));
      setNotice(`Imported ${result.imported} rows. Existing owners were not changed.`);
      setImported(result);
      setPreview(null);
      setPreviewed(null);
      setAccounts(null);
      setObjects(null);
      setUsersName('');
      setOwnersName('');
    } catch (e) {
      // Outcome unknown or refused: the preview no longer describes the state, so it is dropped.
      setPreview(null);
      setPreviewed(null);
      if (unknownOutcome(e)) setActionError(UNKNOWN_OUTCOME);
      else setActionError(isAdminRefusal(e) ? 'API owner role required' : writeError(e, 'Not imported'));
    } finally {
      setBusy(false);
    }
  }

  return (
    <section aria-labelledby="import-title" className="page">
      <div className="page-head">
        <h1 id="import-title" tabIndex={-1}>Import</h1>
      </div>
      <p className="page-sub">Load users and record owners from a CSV file</p>

      {!owner && <p className="muted">API owner role required</p>}
      {notice && <p className="banner" role="status">{notice}</p>}
      {actionError && <p className="banner error" role="alert">{actionError}</p>}

      <section className="card" aria-labelledby="import-files">
        <h2 id="import-files" className="card-section-title">Files</h2>
        <p className="muted">Preview writes nothing. Existing owners are never overwritten.</p>
        <div className="form-grid">
          <label className="field" htmlFor={usersId}>
            <span>Users file (email, user_id, company)</span>
            <input id={usersId} type="file" accept=".csv,text/csv" onChange={(ev) => void pick(ev, 'users')} disabled={!owner || busy} />
          </label>
          <label className="field" htmlFor={ownersId}>
            <span>Owners file (type, id, owner, company)</span>
            <input id={ownersId} type="file" accept=".csv,text/csv" onChange={(ev) => void pick(ev, 'owners')} disabled={!owner || busy} />
          </label>
        </div>
        {usersError && <p className="error" role="alert">{usersError}</p>}
        {ownersError && <p className="error" role="alert">{ownersError}</p>}
        {(usersName || ownersName) && (
          <p className="muted">
            {usersName && <>Users: {accounts?.length ?? 0} rows. </>}
            {ownersName && <>Owners: {objects?.length ?? 0} rows.</>}
          </p>
        )}
        <div className="form-actions">
          <button type="button" className="btn" onClick={() => void runPreview()} disabled={!owner || busy || body === null}>
            Preview
          </button>
          <button type="button" className="btn btn-primary" onClick={() => void runImport()} disabled={!canImport || busy}>
            {busy ? 'Saving...' : 'Import'}
          </button>
        </div>
      </section>

      {owner && preview && (
        <section className="card" aria-labelledby="import-preview">
          <h2 id="import-preview">Preview</h2>
          <p>{preview.imported} rows would be added. {preview.rejected.length} rejected.</p>
          <RejectedRows rows={preview.rejected} />
        </section>
      )}

      {owner && imported && (
        <section className="card" aria-labelledby="import-result">
          <h2 id="import-result">Import result</h2>
          <p>{imported.imported} rows imported. {imported.rejected.length} rejected.</p>
          <RejectedRows rows={imported.rejected} />
        </section>
      )}
    </section>
  );
}
