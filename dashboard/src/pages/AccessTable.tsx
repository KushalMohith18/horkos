import { useEffect, useId, useRef, useState, type ChangeEvent } from 'react';
import { api, ApiError } from '../api';
import type { AccessItem, AccessList, IconName, ObjectRef, Sensitivity, SpecResult } from '../types';
import { ADMIN_REQUIRED, ConfirmDialog, LoadError, Skeleton, messageOf, useLoad, type Me } from './ui';
import { Icon } from './Icon';

// Role names follow docs/contracts.md section 10.
const ROLES: string[] = ['customer', 'admin'];
const SENSITIVITIES: Sensitivity[] = ['public_read', 'normal', 'sensitive'];
const SENSITIVITY_LABEL: Record<Sensitivity, string> = { public_read: 'Public read', normal: 'Normal', sensitive: 'Sensitive' };
const RANK: Record<string, number> = { public_read: 0, normal: 1, sensitive: 2 };
const OBJECT_TYPES: string[] = ['user', 'order', 'invoice', 'account', 'card', 'payment'];
const LOCATIONS: ObjectRef['location'][] = ['path', 'query', 'body', 'response'];
const CREATES = ['order', 'payment', 'invoice'];
const MAX_SPEC_BYTES = 1024 * 1024;
const CONFLICT = 'Someone else changed this table. Check the latest version, then save again.';
const ROW_CHANGED = 'Someone else changed this rule. The form now shows the latest values: make your change again.';

type Draft = {
  version: number; // table version the admin was looking at when editing started
  base: string; // the rule as it was then
  roles: string[];
  sensitivity: Sensitivity;
  object_refs: ObjectRef[];
  creates: string;
  prev_step: string | null;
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
  const refKey = (o: ObjectRef) => `${o.type}/${o.location}/${o.name}`;
  const kept = new Set(d.object_refs.map(refKey));
  return (
    (d.admin_any_object && !orig.admin_any_object) ||
    RANK[d.sensitivity] < RANK[orig.sensitivity] ||
    d.roles.some((role) => !orig.roles.includes(role)) ||
    Number(d.rate_limit_per_min) > orig.rate_limit_per_min ||
    (!!orig.prev_step && d.prev_step?.trim() !== orig.prev_step) ||
    (!!orig.creates && d.creates !== orig.creates.type) ||
    orig.object_refs.some((o) => !kept.has(refKey(o)))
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
    sensitivity: r.sensitivity,
    object_refs: r.object_refs.map((o) => ({ ...o })),
    creates: r.creates?.type ?? '',
    prev_step: r.prev_step,
    admin_any_object: r.admin_any_object,
    rate_limit_per_min: String(r.rate_limit_per_min),
  };
}

export default function AccessTable({ me }: { me: Me }) {
  const admin = me.role === 'admin';
  const { data, error, loading, reload, updatedAt } = useLoad<AccessList>(() =>
    api<AccessList>('GET', '/access-rules'),
  );
  const [selected, setSelected] = useState<Set<number>>(new Set());
  const [notice, setNotice] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [diff, setDiff] = useState<SpecResult | null>(null);
  const [busy, setBusy] = useState(false);
  const [editId, setEditId] = useState<number | null>(null);
  const [draft, setDraft] = useState<Draft | null>(null);
  const [draftError, setDraftError] = useState<string | null>(null);
  const [confirmWeaken, setConfirmWeaken] = useState(false);

  const titleRef = useRef<HTMLHeadingElement>(null);
  const returnTo = useRef<number | null>(null);

  const items = data?.items ?? [];
  const unapproved = items.filter((r) => !r.approved).length;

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

  function toggle(id: number) {
    setSelected((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  }

  async function upload(ev: ChangeEvent<HTMLInputElement>) {
    const file = ev.target.files?.[0];
    ev.target.value = '';
    if (!file) return;
    setNotice(null);
    setActionError(null);
    setDiff(null);
    if (!/\.(json|ya?ml)$/i.test(file.name)) {
      setActionError('Specification rejected: use a .json, .yaml or .yml file. The current table is unchanged.');
      return;
    }
    if (file.size > MAX_SPEC_BYTES) {
      setActionError('Specification rejected: the file is larger than 1 MB. The current table is unchanged.');
      return;
    }
    const form = new FormData();
    form.append('file', file);
    setBusy(true);
    try {
      setDiff(await api<SpecResult>('POST', '/specs', form));
      setSelected(new Set());
      reload();
    } catch (e) {
      setActionError(`Specification rejected: ${messageOf(e)}. The current table is unchanged.`);
    } finally {
      setBusy(false);
    }
  }

  async function approve() {
    if (!data || selected.size === 0) return;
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
      } else setActionError(`Not saved: ${messageOf(e)}`);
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
    if (draft.roles.length === 0 && !items.find((r) => r.id === editId)?.public) {
      setDraftError('Choose at least one role.');
      return;
    }
    if (draft.object_refs.some((o) => o.name.trim() === '')) {
      setDraftError('Every ID field needs a name.');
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
    const original = items.find((r) => r.id === editId);
    try {
      await api<AccessItem>('PATCH', `/access-rules/${editId}`, {
        version: draft.version,
        roles: draft.roles,
        sensitivity: draft.sensitivity,
        object_refs: draft.object_refs,
        creates:
          draft.creates === ''
            ? null
            : original?.creates?.type === draft.creates
              ? original.creates
              : { type: draft.creates, response_field: draft.creates === 'payment' ? 'payment_id' : draft.creates === 'invoice' ? 'invoice_id' : 'id' },
        prev_step: draft.prev_step && draft.prev_step.trim() !== '' ? draft.prev_step.trim() : null,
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
      else if (e instanceof ApiError && e.status === 403) setDraftError(ADMIN_REQUIRED);
      else setDraftError(`Not saved: ${messageOf(e)}`);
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
        <label className="field-inline">
          <span>Upload specification (.json, .yaml, max 1 MB)</span>
          <input
            type="file"
            accept=".json,.yaml,.yml,application/json,application/yaml,text/yaml"
            onChange={upload}
            disabled={!admin || busy}
          />
        </label>
        <button type="button" className="btn btn-primary" onClick={approve} disabled={!admin || busy || selected.size === 0}>
          Approve selected ({selected.size})
        </button>
        {!admin && <span className="muted">{ADMIN_REQUIRED}</span>}
      </div>

      {diff && (
        <p className="banner" role="status">
          Added {diff.added.length}, changed {diff.changed.length}, removed {diff.removed.length}.
        </p>
      )}
      {notice && <p className="banner" role="status">{notice}</p>}
      {actionError && <p className="banner error" role="alert">{actionError}</p>}

      {loading && !data && <Skeleton label="Loading access rules..." />}
      {error && !data && <LoadError message="Could not load the access table." onRetry={reload} />}
      {error && data && (
        <p className="banner" role="status">
          Connection lost. Showing data from {updatedAt ? new Date(updatedAt * 1000).toLocaleTimeString() : 'earlier'}.
        </p>
      )}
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
                    </td>
                    <td>
                      <button
                        type="button"
                        id={`edit-${r.id}`}
                        className="btn"
                        onClick={() => startEdit(r)}
                        disabled={!admin || busy || editId !== null}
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

  function setRef(i: number, patch: Partial<ObjectRef>) {
    setDraft({ object_refs: draft.object_refs.map((o, j) => (j === i ? { ...o, ...patch } : o)) });
  }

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

      <div className="form-group">
        <label htmlFor={`${id}-sens`}>Sensitivity</label>
        <select
          id={`${id}-sens`}
          value={draft.sensitivity}
          onChange={(e) => setDraft({ sensitivity: e.target.value as Sensitivity })}
        >
          {SENSITIVITIES.map((s) => (
            <option key={s} value={s}>
              {SENSITIVITY_LABEL[s]}
            </option>
          ))}
        </select>
      </div>

      <fieldset className="form-group">
        <legend>ID fields</legend>
        {draft.object_refs.map((o, i) => (
          <div className="id-row" key={i}>
            <label>
              <span className="sr-only">Type</span>
              <select value={o.type} onChange={(e) => setRef(i, { type: e.target.value })}>
                {(OBJECT_TYPES.includes(o.type) ? OBJECT_TYPES : [o.type, ...OBJECT_TYPES]).map((t) => (
                  <option key={t} value={t}>
                    {t}
                  </option>
                ))}
              </select>
            </label>
            <label>
              <span className="sr-only">Location</span>
              <select value={o.location} onChange={(e) => setRef(i, { location: e.target.value as ObjectRef['location'] })}>
                {LOCATIONS.map((l) => (
                  <option key={l} value={l}>
                    {l}
                  </option>
                ))}
              </select>
            </label>
            <label>
              <span className="sr-only">Name</span>
              <input
                className="mono"
                value={o.name}
                maxLength={100}
                onChange={(e) => setRef(i, { name: e.target.value })}
              />
            </label>
            <button
              type="button"
              className="btn"
              onClick={() => setDraft({ object_refs: draft.object_refs.filter((_, j) => j !== i) })}
            >
              Remove
            </button>
          </div>
        ))}
        <button
          type="button"
          className="btn"
          onClick={() => setDraft({ object_refs: [...draft.object_refs, { type: 'order', location: 'path', name: '' }] })}
        >
          Add ID field
        </button>
      </fieldset>

      <div className="form-group">
        <label htmlFor={`${id}-creates`}>Creates</label>
        <select
          id={`${id}-creates`}
          value={draft.creates}
          onChange={(e) => setDraft({ creates: e.target.value })}
        >
          <option value="">None</option>
          {CREATES.map((c) => (
            <option key={c} value={c}>
              {c}
            </option>
          ))}
        </select>
      </div>

      <div className="form-group">
        <label htmlFor={`${id}-prev`}>Previous step</label>
        <input
          id={`${id}-prev`}
          className="mono"
          value={draft.prev_step ?? ''}
          maxLength={200}
          onChange={(e) => setDraft({ prev_step: e.target.value })}
        />
      </div>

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
