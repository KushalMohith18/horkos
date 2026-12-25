import { useEffect, useId, useRef, useState } from 'react';
import { api, ApiError } from '../api';
import type { AccessItem, AccessList, IconName, Sensitivity } from '../types';
import { ADMIN_REQUIRED, ConfirmDialog, ConnectionLost, LoadError, Skeleton, UNKNOWN_OUTCOME, isAdminRefusal, unknownOutcome, useLoad, writeError, type Me } from './ui';
import { Icon } from './Icon';

// Role names follow docs/contracts.md section 10.
const ROLES: string[] = ['customer', 'admin'];
// Built-in record types (docs/contracts.md section 11, PUT /identifiers).
// shortcut: built-in types only; a company's own type names need the API until the UI lists them.
const RECORD_TYPES = ['user', 'order', 'invoice', 'account', 'card', 'payment'];
interface Resolution {
  path_ids: { operation: string; name: string }[];
}
const SENSITIVITY_LABEL: Record<Sensitivity, string> = { public_read: 'Public read', normal: 'Normal', sensitive: 'Sensitive' };
const CONFLICT = 'Someone else changed this table. Check the latest version, then save again.';
const ROW_CHANGED = 'Someone else changed this rule. The form now shows the latest values: make your change again.';

type Draft = {
  version: number; // table version the admin was looking at when editing started
  base: string; // the rule as it was then
  roles: string[];
  admin_any_object: boolean;
  rate_limit_per_min: string;
};

const STATUS: Record<string, { icon: IconName; word: string }> = {
  approved: { icon: 'check', word: 'Approved' },
  needs: { icon: 'bang', word: 'Needs approval' },
  new: { icon: 'plus', word: 'New' },
  changed: { icon: 'tilde', word: 'Changed' },
  removed: { icon: 'minus', word: 'Removed' },
};

function statusOf(r: AccessItem) {
  const change = r.change?.toLowerCase();
  if (change && STATUS[change]) return STATUS[change];
  return r.approved ? STATUS.approved : STATUS.needs;
}

function weakens(orig: AccessItem, d: Draft): boolean {
  return (
    (d.admin_any_object && !orig.admin_any_object) ||
    d.roles.some((role) => !orig.roles.includes(role)) ||
    Number(d.rate_limit_per_min) > orig.rate_limit_per_min
  );
}

function ruleKey(r: AccessItem): string {
  return JSON.stringify([r.public, r.flow, r.roles, r.sensitivity, r.object_refs, r.creates, r.prev_step, r.admin_any_object, r.rate_limit_per_min]);
}

function toDraft(r: AccessItem, version: number): Draft {
  return {
    version,
    base: ruleKey(r),
    roles: [...r.roles],
    admin_any_object: r.admin_any_object,
    rate_limit_per_min: String(r.rate_limit_per_min),
  };
}

export default function AccessTable({ me }: { me: Me }) {
  const admin = me.role === 'admin';
  const { data, error, loading, reload, updatedAt } = useLoad<AccessList>(() =>
    api<AccessList>('GET', '/access-rules'),
  );
  const owner = me.role === 'api_owner';
  // Unmapped path IDs block approval of selected non-public rules (docs/design.md section 7).
  // The API owner has no company of its own: it names one, then reads and maps that company's path IDs (fresh code, audited).
  const ids = useLoad<Resolution | null>(() => (owner ? Promise.resolve(null) : api<Resolution>('GET', '/identifiers')));
  const companies = useLoad<string[] | null>(() =>
    owner
      ? api<{ items: { company: string | null }[] }>('GET', '/accounts').then((r) => [...new Set(r.items.map((a) => a.company).filter((c): c is string => !!c))])
      : Promise.resolve(null),
  );
  const [company, setCompany] = useState('');
  const [owned, setOwned] = useState<Resolution | null>(null);
  const [types, setTypes] = useState<Record<string, string>>({});
  const [idBusy, setIdBusy] = useState(false);
  const [idError, setIdError] = useState<string | null>(null);
  const [idNotice, setIdNotice] = useState<string | null>(null);
  const pathIds = (owner ? owned : ids.data)?.path_ids ?? [];
  const unmappedNames = [...new Set(pathIds.map((p) => p.name))];
  const [selected, setSelected] = useState<Set<number>>(new Set());
  const [notice, setNotice] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);
  const [editId, setEditId] = useState<number | null>(null);
  const [draft, setDraft] = useState<Draft | null>(null);
  const [draftError, setDraftError] = useState<string | null>(null);
  const [confirmWeaken, setConfirmWeaken] = useState(false);

  const titleRef = useRef<HTMLHeadingElement>(null);
  const returnTo = useRef<number | null>(null);

  const items = data?.items ?? [];
  const unapproved = items.filter((r) => !r.approved).length;
  // The server refuses only selected non-public rules that use an unmapped path ID (same check, by operation).
  const selectedOps = new Set(items.filter((r) => selected.has(r.id) && !r.public).map((r) => r.operation));
  const blockedIds = [...new Set(pathIds.filter((p) => selectedOps.has(p.operation)).map((p) => p.name))];

  // A new table version may have changed a ticked rule: it must be looked at and ticked again.
  useEffect(() => setSelected(new Set()), [data?.version]);

  // An upload or reload can remove the row being edited; drop the edit or Edit stays disabled.
  useEffect(() => {
    if (editId === null || !data || data.items.some((r) => r.id === editId)) return;
    cancelEdit();
    setActionError('The rule you were editing is no longer in the table. Your edit was not saved.');
  }, [data, editId]);

  // After a reload the edit moves to the new table version, but only if its own rule is unchanged.
  useEffect(() => {
    const row = data?.items.find((r) => r.id === editId);
    if (!data || !row || !draft || draft.version === data.version) return;
    if (ruleKey(row) === draft.base) {
      setDraft({ ...draft, version: data.version });
    } else {
      setDraft(toDraft(row, data.version));
      setConfirmWeaken(false);
      setDraftError(ROW_CHANGED);
    }
  }, [data, editId]);

  // Focus goes back to the row once the form has closed and its Edit button is enabled again.
  useEffect(() => {
    if (returnTo.current === null || editId !== null || busy) return;
    (document.getElementById(`edit-${returnTo.current}`) ?? titleRef.current)?.focus();
    returnTo.current = null;
  });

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

  function toggle(id: number) {
    setSelected((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  }

  async function approve() {
    if (!data || selected.size === 0 || blockedIds.length > 0) return;
    setBusy(true);
    setNotice(null);
    setActionError(null);
    try {
      const res = await api<{ applied: boolean }>('POST', '/access-rules/approve', {
        version: data.version,
        ids: [...selected],
      });
      if (res.applied) {
        setNotice(`Approved ${selected.size} rule${selected.size === 1 ? '' : 's'}.`);
        setSelected(new Set());
      } else {
        setSelected(new Set()); // review again before approving
        setActionError('Not applied. Review the latest table, then approve again.');
      }
      reload();
    } catch (e) {
      if (e instanceof ApiError && e.status === 409) {
        setSelected(new Set());
        setActionError(CONFLICT);
        reload();
      } else {
        setActionError(writeError(e));
        if (unknownOutcome(e)) reload();
      }
    } finally {
      setBusy(false);
    }
  }

  function requestSave() {
    if (!draft) return;
    const n = Number(draft.rate_limit_per_min);
    if (!Number.isInteger(n) || n < 1) {
      setDraftError('Rate limit must be a whole number of at least 1.');
      return;
    }
    if (draft.roles.length === 0) {
      setDraftError('Choose at least one role.');
      return;
    }
    setDraftError(null);
    const orig = items.find((r) => r.id === editId);
    if (orig && weakens(orig, draft)) {
      setConfirmWeaken(true);
      return;
    }
    void save();
  }

  async function save() {
    if (!draft || editId === null) return;
    setConfirmWeaken(false);
    setBusy(true);
    setDraftError(null);
    setNotice(null);
    try {
      // The server accepts only these fields (docs/contracts.md section 11).
      await api<AccessItem>('PATCH', `/access-rules/${editId}`, {
        version: draft.version,
        roles: draft.roles,
        admin_any_object: draft.admin_any_object,
        rate_limit_per_min: Number(draft.rate_limit_per_min),
      });
      returnTo.current = editId;
      setEditId(null);
      setDraft(null);
      setNotice('Rule saved.');
      reload();
    } catch (e) {
      if (e instanceof ApiError && e.status === 409) {
        setDraftError(CONFLICT);
        reload(); // the effect above keeps the typed input unless this rule itself changed
      }
      else if (isAdminRefusal(e)) setDraftError(ADMIN_REQUIRED);
      else if (unknownOutcome(e)) {
        // Close the form: after the reload it could blame our own write on someone else.
        cancelEdit();
        setActionError(writeError(e));
        reload();
      } else setDraftError(writeError(e));
    } finally {
      setBusy(false);
    }
  }

  function startEdit(r: AccessItem) {
    if (!data) return;
    setEditId(r.id);
    setDraft(toDraft(r, data.version));
    setDraftError(null);
    setNotice(null);
  }

  function cancelEdit() {
    returnTo.current = editId;
    setEditId(null);
    setDraft(null);
    setDraftError(null);
    setConfirmWeaken(false);
  }

  const editing = editId !== null ? items.find((r) => r.id === editId) : undefined;

  return (
    <section aria-labelledby="access-title">
      <div className="page-head">
        <h1 id="access-title" ref={titleRef} tabIndex={-1}>Access table</h1>
        {data && <span className="muted">Version {data.version} · {unapproved} need approval</span>}
      </div>

      <div className="toolbar">
        <button type="button" className="btn btn-primary" onClick={approve} disabled={!admin || busy || selected.size === 0 || blockedIds.length > 0}>
          Approve selected ({selected.size})
        </button>
        {blockedIds.length > 0 && (
          <span className="muted">Unmapped path IDs in the selection: {blockedIds.join(', ')}. The API owner must map them.</span>
        )}
        {!admin && <span className="muted">{ADMIN_REQUIRED}</span>}
      </div>

      {owner && (
        <section className="card edit-form" aria-labelledby="path-ids-title">
          <h2 id="path-ids-title">Path IDs</h2>
          <label className="field">
            <span>Company</span>
            <select value={company} onChange={(ev) => void chooseCompany(ev.target.value)} disabled={idBusy}>
              <option value="">Choose a company</option>
              {(companies.data ?? []).map((c) => <option key={c} value={c}>{c}</option>)}
            </select>
          </label>
          {idNotice && <p className="banner" role="status">{idNotice}</p>}
          {idError && <p className="banner error" role="alert">{idError}</p>}
          {company && unmappedNames.length > 0 && <p className="muted">Map every path ID first.</p>}
          {company && unmappedNames.map((name) => (
            <div key={name} className="check">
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
        </section>
      )}

      {notice && <p className="banner" role="status">{notice}</p>}
      {actionError && <p className="banner error" role="alert">{actionError}</p>}

      {loading && !data && <Skeleton label="Loading access rules..." />}
      {error && !data && <LoadError message="Could not load the access table." onRetry={reload} />}
      <ConnectionLost since={error && data ? (updatedAt ? new Date(updatedAt * 1000).toLocaleTimeString() : 'earlier') : null} />
      {data && items.length === 0 && <p>No rules yet. Upload an OpenAPI specification.</p>}

      {items.length > 0 && (
        <div className="table-wrap">
          <table className="table">
            <thead>
              <tr>
                <th scope="col">Select</th>
                <th scope="col">Operation</th>
                <th scope="col">Roles</th>
                <th scope="col">Sensitivity</th>
                <th scope="col">ID fields</th>
                <th scope="col">Previous step</th>
                <th scope="col">Limit per min</th>
                <th scope="col">Status</th>
                <th scope="col">Edit</th>
              </tr>
            </thead>
            <tbody>
              {items.map((r) => {
                const st = statusOf(r);
                return (
                  <tr key={r.id}>
                    <td>
                      <input
                        type="checkbox"
                        aria-label={`Select ${r.operation}`}
                        checked={selected.has(r.id)}
                        onChange={() => toggle(r.id)}
                        disabled={!admin || busy}
                      />
                    </td>
                    <td>
                      <span className="mono">{r.operation}</span>
                      {/* What an approval also grants, so it is never approved unseen. */}
                      <div className="muted">
                        {[r.public && 'Public', r.creates && `Creates ${r.creates.type}`, r.admin_any_object && 'Admin may access any object']
                          .filter(Boolean)
                          .join(' \u00B7 ')}
                      </div>
                    </td>
                    <td>{r.roles.join(', ')}</td>
                    <td>{SENSITIVITY_LABEL[r.sensitivity]}</td>
                    <td className="mono">
                      {r.object_refs.length
                        ? r.object_refs.map((o) => `${o.name} (${o.type}, ${o.location})`).join('; ')
                        : 'None'}
                    </td>
                    <td className="mono">{r.prev_step ?? 'None'}</td>
                    <td>{r.rate_limit_per_min}</td>
                    <td>
                      <span className={`status status-${st.word.toLowerCase().replace(/\s+/g, '-')}`}>
                        <Icon name={st.icon} /> {st.word}
                      </span>
                      {!r.approved && <div className="muted">Not approved. Refused in block mode.</div>}
                    </td>
                    <td>
                      {/* The server refuses edits to public operations (422). */}
                      <button
                        type="button"
                        id={`edit-${r.id}`}
                        className="btn"
                        onClick={() => startEdit(r)}
                        disabled={!admin || busy || editId !== null || r.public}
                        aria-label={`Edit ${r.operation}`}
                      >
                        Edit
                      </button>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}

      {editing && draft && (
        <EditForm
          rule={editing}
          draft={draft}
          setDraft={(patch) => setDraft((d) => (d ? { ...d, ...patch } : d))}
          busy={busy}
          error={draftError}
          onSave={requestSave}
          onCancel={cancelEdit}
        />
      )}

      <ConfirmDialog
        open={confirmWeaken}
        title="Weaken protection?"
        confirmLabel="Save change"
        danger
        busy={busy}
        onConfirm={save}
        onCancel={() => setConfirmWeaken(false)}
      >
        <p>This weakens protection for this operation.</p>
      </ConfirmDialog>
    </section>
  );
}

function EditForm({
  rule,
  draft,
  setDraft,
  busy,
  error,
  onSave,
  onCancel,
}: {
  rule: AccessItem;
  draft: Draft;
  setDraft: (patch: Partial<Draft>) => void;
  busy: boolean;
  error: string | null;
  onSave: () => void;
  onCancel: () => void;
}) {
  const id = useId();
  const headingRef = useRef<HTMLHeadingElement>(null);

  // The form sits below the table: focusing its heading also scrolls it into view.
  useEffect(() => headingRef.current?.focus(), []);
  // A refused save disabled the focused button; give keyboard users their place back.
  useEffect(() => {
    if (!busy && error && document.activeElement === document.body) headingRef.current?.focus();
  }, [busy, error]);

  return (
    <form
      className="card edit-form"
      aria-labelledby={`${id}-title`}
      onSubmit={(e) => {
        e.preventDefault();
        onSave();
      }}
    >
      <h3 id={`${id}-title`} ref={headingRef} tabIndex={-1}>Edit <span className="mono">{rule.operation}</span></h3>
      <p className="muted">
        Flow: <span className="mono">{rule.flow ?? 'none'}</span> · Public: {rule.public ? 'Yes' : 'No'} (read-only)
      </p>

      <fieldset className="form-group">
        <legend>Roles</legend>
        {ROLES.map((role) => (
          <label key={role} className="check">
            <input
              type="checkbox"
              checked={draft.roles.includes(role)}
              onChange={(e) =>
                setDraft({
                  roles: e.target.checked ? [...draft.roles, role] : draft.roles.filter((x) => x !== role),
                })
              }
            />{' '}
            {role}
          </label>
        ))}
      </fieldset>

      <dl className="facts">
        <dt>Sensitivity</dt>
        <dd>{SENSITIVITY_LABEL[rule.sensitivity]}</dd>
        <dt>ID fields</dt>
        <dd className="mono">
          {rule.object_refs.length ? rule.object_refs.map((o) => `${o.name} (${o.type}, ${o.location})`).join('; ') : 'None'}
        </dd>
        <dt>Creates</dt>
        <dd>{rule.creates?.type ?? 'None'}</dd>
        <dt>Previous step</dt>
        <dd className="mono">{rule.prev_step ?? 'None'}</dd>
      </dl>
      <p className="muted">These four fields are read-only here.</p>

      <div className="form-group">
        <label htmlFor={`${id}-rate`}>Limit per min</label>
        <input
          id={`${id}-rate`}
          type="number"
          min={1}
          value={draft.rate_limit_per_min}
          onChange={(e) => setDraft({ rate_limit_per_min: e.target.value })}
        />
      </div>

      <label className="check">
        <input
          type="checkbox"
          checked={draft.admin_any_object}
          onChange={(e) => setDraft({ admin_any_object: e.target.checked })}
        />{' '}
        Admin may access any object
      </label>

      {error && (
        <p className="banner error" role="alert">
          {error}
        </p>
      )}

      <div className="dialog-actions">
        <button type="button" className="btn" onClick={onCancel} disabled={busy}>
          Cancel
        </button>
        <button type="submit" className="btn btn-primary" disabled={busy}>
          Save
        </button>
      </div>
    </form>
  );
}
