import { useId, useState, type FormEvent } from 'react';
import { api } from '../api';
import { ConfirmDialog, ConnectionLost, LoadError, Skeleton, UNKNOWN_OUTCOME, isAdminRefusal, unknownOutcome, useLoad, writeError, type Me } from './ui';
import { CountBadge } from '../components/ReactBits';
import { Icon } from './Icon';

// Shapes of docs/contracts.md section 11 (/accounts). API owner only; every call needs a fresh code.
export type AccountRole = 'admin' | 'viewer' | 'api_owner';
export interface Account {
  username: string;
  company: string | null;
  role: AccountRole;
  disabled: boolean;
}
interface AccountList {
  items: Account[];
}
interface Created {
  username: string;
  company: string | null;
  role: AccountRole;
  setup_code: string;
}

const ROLE_LABEL: Record<AccountRole, string> = { admin: 'Company admin', viewer: 'Viewer', api_owner: 'API owner' };
const NEW_ROLES: AccountRole[] = ['admin', 'viewer'];
const USERNAME_RE = /^[A-Za-z0-9._-]{1,64}$/;

type Action = { kind: 'role' | 'disable' | 'reset'; account: Account };

export default function Accounts({ me }: { me: Me }) {
  const { data, error, loading, reload, updatedAt } = useLoad<AccountList>(() => api<AccountList>('GET', '/accounts'));
  const [notice, setNotice] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  // The temporary password is shown once, then dropped from the screen.
  const [setupCode, setSetupCode] = useState<{ username: string; code: string } | null>(null);
  const [busy, setBusy] = useState(false);
  const [action, setAction] = useState<Action | null>(null);
  const [newRole, setNewRole] = useState<AccountRole>('viewer');
  const [dialogRole, setDialogRole] = useState<AccountRole>('viewer'); // the Change role dialog only
  const [username, setUsername] = useState('');
  const [company, setCompany] = useState('');
  const [formError, setFormError] = useState<string | null>(null);
  const formId = useId();

  const items = data?.items ?? [];

  function clearMessages() {
    setNotice(null);
    setActionError(null);
  }

  async function create(ev: FormEvent) {
    ev.preventDefault();
    clearMessages();
    if (!USERNAME_RE.test(username.trim()) || !company.trim()) {
      setFormError('Give a username of letters, digits, dots, dashes or underscores, and a company.');
      return;
    }
    setFormError(null);
    setBusy(true);
    try {
      const created = await api<Created>('POST', '/accounts', { username: username.trim(), company: company.trim(), role: newRole });
      setSetupCode({ username: created.username, code: created.setup_code });
      setUsername('');
      setNotice(`Account ${created.username} created.`);
      reload();
    } catch (e) {
      // The form keeps its input so the owner can correct it. The list is reloaded: a lost answer may have changed it.
      reload();
      setFormError(unknownOutcome(e) ? UNKNOWN_OUTCOME : writeError(e));
    } finally {
      setBusy(false);
    }
  }

  async function confirmAction() {
    if (!action) return;
    const target = action.account;
    setBusy(true);
    clearMessages();
    try {
      if (action.kind === 'role') {
        await api<unknown>('PATCH', `/accounts/${encodeURIComponent(target.username)}`, { role: dialogRole });
        setNotice(`Role of ${target.username} changed.`);
      } else if (action.kind === 'disable') {
        await api<void>('POST', `/accounts/${encodeURIComponent(target.username)}/disable`);
        setNotice(`Account ${target.username} disabled.`);
      } else {
        const reset = await api<{ username: string; setup_code: string }>('POST', `/accounts/${encodeURIComponent(target.username)}/reset`);
        setSetupCode({ username: reset.username, code: reset.setup_code });
        setNotice(`Account ${target.username} reset. Its sessions ended.`);
      }
      setAction(null);
      reload();
    } catch (e) {
      setAction(null);
      reload();
      setActionError(unknownOutcome(e) ? UNKNOWN_OUTCOME : isAdminRefusal(e) ? 'API owner role required' : writeError(e));
    } finally {
      setBusy(false);
    }
  }

  function openAction(kind: Action['kind'], account: Account) {
    clearMessages();
    setDialogRole(account.role === 'admin' ? 'viewer' : 'admin'); // the other company role
    setAction({ kind, account });
  }

  const forbidden = error && data === null && /forbidden|role required|fresh code/i.test(error);

  return (
    <section aria-labelledby="accounts-title" className="page">
      <div className="page-head">
        <h1 id="accounts-title" tabIndex={-1}>Accounts</h1>
        {items.length > 0 && <CountBadge count={items.length} label={`${items.length} accounts`} />}
      </div>
      <p className="page-sub">Who can sign in to this dashboard</p>

      {notice && <p className="banner" role="status">{notice}</p>}
      {actionError && <p className="banner error" role="alert">{actionError}</p>}
      {setupCode && (
        <section className="card" aria-label="Temporary password">
          <p>
            Temporary password for <span className="mono">{setupCode.username}</span>, shown once. It must be changed at the first sign-in.
          </p>
          <p className="mono secret" data-testid="setup-code">{setupCode.code}</p>
          <button type="button" className="btn" onClick={() => setSetupCode(null)}>Done</button>
        </section>
      )}

      {loading && !data && <Skeleton label="Loading accounts..." />}
      {error && !data && <LoadError message={forbidden ? 'Fresh code or API owner role required.' : 'Could not load accounts.'} onRetry={reload} />}
      <ConnectionLost since={error && data ? (updatedAt ? new Date(updatedAt * 1000).toLocaleTimeString() : 'earlier') : null} />

      {data && items.length === 0 && <div className="card empty-state"><p>No accounts yet.</p></div>}

      {items.length > 0 && (
        <div className="card card-table">
          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr>
                  <th scope="col">Username</th>
                  <th scope="col">Company</th>
                  <th scope="col">Role</th>
                  <th scope="col">State</th>
                  <th scope="col">Actions</th>
                </tr>
              </thead>
              <tbody>
                {items.map((a) => {
                  const own = a.username === me.username;
                  return (
                    <tr key={a.username}>
                      <td className="mono">{a.username}{own && ' (you)'}</td>
                      <td>{a.company ?? 'None'}</td>
                      <td>{ROLE_LABEL[a.role] ?? a.role}</td>
                      <td>
                        <span className={`status ${a.disabled ? 'status-removed' : 'status-approved'}`}>
                          <Icon name={a.disabled ? 'minus' : 'check'} /> {a.disabled ? 'Disabled' : 'Active'}
                        </span>
                      </td>
                      <td>
                        <div className="actions-cell">
                          <button type="button" className="btn" onClick={() => openAction('role', a)} disabled={busy || own || a.disabled}
                            aria-label={`Change role of ${a.username}`}>
                            Change role
                          </button>
                          <button type="button" className="btn" onClick={() => openAction('reset', a)} disabled={busy || own}
                            aria-label={`Reset ${a.username}`}>
                            Reset
                          </button>
                          <button type="button" className="btn btn-danger" onClick={() => openAction('disable', a)} disabled={busy || own || a.disabled}
                            aria-label={`Disable ${a.username}`}>
                            Disable
                          </button>
                        </div>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {action && (
        <ConfirmDialog
          open
          title={action.kind === 'role' ? 'Change role?' : action.kind === 'disable' ? 'Disable account?' : 'Reset account?'}
          confirmLabel={action.kind === 'role' ? 'Change role' : action.kind === 'disable' ? 'Disable' : 'Reset'}
          danger={action.kind !== 'role'}
          busy={busy}
          onConfirm={() => void confirmAction()}
          onCancel={() => setAction(null)}
        >
          <p>
            {action.kind === 'role' && <>Change the role of <span className="mono">{action.account.username}</span>. Its sessions end.</>}
            {action.kind === 'disable' && <>Disable <span className="mono">{action.account.username}</span>. Its sessions end and it cannot sign in.</>}
            {action.kind === 'reset' && <>Reset <span className="mono">{action.account.username}</span>. The old password stops working, its sessions end, and a new temporary password is shown once.</>}
          </p>
          {action.kind === 'role' && (
            <label className="field">
              <span>New role</span>
              <select value={dialogRole} onChange={(ev) => setDialogRole(ev.target.value as AccountRole)} disabled={busy}>
                {NEW_ROLES.map((r) => (
                  <option key={r} value={r}>{ROLE_LABEL[r]}</option>
                ))}
              </select>
            </label>
          )}
        </ConfirmDialog>
      )}

      <section className="card" aria-labelledby={`${formId}-title`}>
        <h2 id={`${formId}-title`} className="card-section-title">New account</h2>
        <form onSubmit={(ev) => void create(ev)} noValidate>
          <div className="form-grid">
            <label className="field">
              <span>Username</span>
              <input type="text" autoComplete="off" value={username} onChange={(ev) => setUsername(ev.target.value)} disabled={busy} required />
            </label>
            <label className="field">
              <span>Company</span>
              <input type="text" autoComplete="off" value={company} onChange={(ev) => setCompany(ev.target.value)} disabled={busy} required />
            </label>
            <label className="field">
              <span>Role</span>
              <select value={newRole} onChange={(ev) => setNewRole(ev.target.value as AccountRole)} disabled={busy}>
                {NEW_ROLES.map((r) => (
                  <option key={r} value={r}>{ROLE_LABEL[r]}</option>
                ))}
              </select>
            </label>
          </div>
          {formError && <p className="error" role="alert">{formError}</p>}
          <div className="form-actions">
            <button type="submit" className="btn btn-primary" disabled={busy}>
              {busy ? 'Saving...' : 'Create account'}
            </button>
          </div>
        </form>
      </section>
    </section>
  );
}
