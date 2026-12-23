import { useEffect, useRef, useState, type KeyboardEvent } from "react";
import { ConfirmDialog } from "./ui";
import { api, ApiError } from "../api";
import { usePoll } from "../usePoll";
import {
  DECISION_INFO,
  REASON_INFO,
  formatTime,
  isoTime,
  type Decision,
  type EventDetail,
  type Me,
} from "../types";

export function DecisionTag({ decision }: { decision: Decision }) {
  const info = DECISION_INFO[decision];
  return (
    <span className={`tag ${info.cls}`}>
      <span aria-hidden="true">{info.icon}</span> {info.label}
    </span>
  );
}

interface PendingAction {
  path: string;
  title: string;
}

interface Props {
  id: string;
  me: Me;
  onClose: () => void;
}

export default function Drawer({ id, me, onClose }: Props) {
  const detail = usePoll(() => api<EventDetail>("GET", `/events/${encodeURIComponent(id)}`), 0);
  const [pending, setPending] = useState<PendingAction | null>(null);
  const [reason, setReason] = useState("");
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState<{ ok: boolean; text: string } | null>(null);
  const panelRef = useRef<HTMLElement>(null);
  const closeRef = useRef<HTMLButtonElement>(null);
  const opener = useRef<Element | null>(null);
  const isAdmin = me.role === "admin";

  useEffect(() => {
    opener.current = document.activeElement;
    closeRef.current?.focus();
    return () => {
      if (opener.current instanceof HTMLElement) opener.current.focus();
    };
  }, []);

  function onKeyDown(event: KeyboardEvent<HTMLElement>) {
    // Escape inside the native dialog is handled by the dialog itself.
    if ((event.target as HTMLElement).closest("dialog")) return;
    if (event.key === "Escape") {
      event.preventDefault();
      onClose();
      return;
    }
    if (event.key !== "Tab" || !panelRef.current) return;
    const items = panelRef.current.querySelectorAll<HTMLElement>("button:not([disabled]), a[href], input, select, textarea");
    if (items.length === 0) return;
    const first = items[0];
    const last = items[items.length - 1];
    if (event.shiftKey && document.activeElement === first) {
      event.preventDefault();
      last.focus();
    } else if (!event.shiftKey && document.activeElement === last) {
      event.preventDefault();
      first.focus();
    }
  }

  async function runAction(action: PendingAction, reason: string) {
    setBusy(true);
    setNotice(null);
    try {
      await api<void>("POST", action.path, { reason });
      setPending(null);
      setNotice({ ok: true, text: "Saved." });
      void detail.reload();
    } catch (err) {
      setPending(null);
      setNotice({ ok: false, text: `Not saved: ${errorText(err)}` });
    } finally {
      setBusy(false);
    }
  }

  function ask(action: PendingAction) {
    setReason("");
    setPending(action);
  }

  async function feedback(verdict: "confirmed" | "false_positive") {
    setBusy(true);
    setNotice(null);
    try {
      await api<void>("POST", `/events/${encodeURIComponent(id)}/feedback`, { verdict });
      setNotice({ ok: true, text: "Saved." });
    } catch (err) {
      setNotice({ ok: false, text: `Not saved: ${errorText(err)}` });
    } finally {
      setBusy(false);
    }
  }

  const d = detail.data;

  return (
    <aside
      ref={panelRef}
      className="drawer"
      role="dialog"
      aria-modal="true"
      aria-labelledby="drawer-title"
      onKeyDown={onKeyDown}
    >
      <header className="drawer-head">
        <h2 id="drawer-title">Event details</h2>
        <button ref={closeRef} type="button" className="btn" onClick={onClose}>
          Close
        </button>
      </header>

      {!d && !detail.error && <p role="status">Loading event...</p>}
      {!d && detail.error != null && (
        <div>
          <p className="error" role="alert">
            {detail.error instanceof ApiError && detail.error.status === 404
              ? "Event not found."
              : "Could not load this event."}
          </p>
          <button type="button" className="btn" onClick={() => void detail.reload()}>
            Retry
          </button>
        </div>
      )}

      {d && (
        <div className="drawer-body">
          <section aria-label="Decision">
            <p>
              <DecisionTag decision={d.decision} /> <time dateTime={isoTime(d.ts)}>{formatTime(d.ts)}</time>
            </p>
            <p className="muted">
              Mode: {d.mode === "alert" ? "Alert" : "Block"} · HTTP status: {d.status ?? "Not sent"}
            </p>
          </section>

          <section aria-labelledby="what-h">
            <h3 id="what-h">What happened</h3>
            {d.decision === "would_block" && d.mode === "alert" && (
              <p>Forwarded in alert mode. Block mode would have refused it.</p>
            )}
            {d.decision === "allow" && d.reasons.length === 0 && <p>No issue found.</p>}
            <ul>
              {d.messages.map((m, i) => (
                <li key={i}>{m}</li>
              ))}
            </ul>
            <h3>Action taken</h3>
            <p>{d.action}</p>
          </section>

          <section aria-labelledby="who-h">
            <h3 id="who-h">Who</h3>
            <dl className="facts">
              <dt>User ID</dt>
              <dd>{d.user_id ?? "Not known"}</dd>
              <dt>Role</dt>
              <dd>{d.role ?? "Not known"}</dd>
              <dt>Session reference</dt>
              <dd>{d.session_ref ?? "None"}</dd>
            </dl>
            {d.session_revoked && (
              <p>
                <span className="tag d-revoke">
                  <span aria-hidden="true">{DECISION_INFO.revoke.icon}</span> Session revoked
                </span>
              </p>
            )}
          </section>

          <section aria-labelledby="chain-h">
            <h3 id="chain-h">Call chain</h3>
            <ol>
              {d.call_chain.map((op, i) => {
                const current = i === d.call_chain.lastIndexOf(d.operation);
                return (
                  <li key={i} aria-current={current ? "step" : undefined}>
                    {op}
                    {current ? " (current step)" : ""}
                  </li>
                );
              })}
            </ol>
            {d.snapshot.unusual_step && (
              <p className="warn">
                <span aria-hidden="true">{"\u26A0"}</span> Unusual step
              </p>
            )}
            {d.snapshot.expected_next && <p>Expected next: {d.snapshot.expected_next}</p>}
          </section>

          <section aria-labelledby="evidence-h">
            <h3 id="evidence-h">Evidence</h3>
            <dl className="facts">
              <dt>Owner match</dt>
              <dd>{d.snapshot.owner_match === null ? "Unknown" : d.snapshot.owner_match ? "Yes" : "No"}</dd>
              <dt>Score</dt>
              <dd>{d.score === null ? "Not scored" : d.score.toFixed(2)}</dd>
              <dt>Latency</dt>
              <dd>{d.latency_ms === null ? "Not measured" : `${d.latency_ms} ms`}</dd>
              <dt>Request ID</dt>
              <dd>{d.request_id}</dd>
            </dl>
            {d.reasons.length > 0 && (
              <>
                <h3>Reasons</h3>
                <ul>
                  {d.reasons.map((code) => (
                    <li key={code}>
                      {REASON_INFO[code] ? `${REASON_INFO[code].label}: ${REASON_INFO[code].check}` : code}
                    </li>
                  ))}
                </ul>
              </>
            )}
          </section>

          <section aria-labelledby="admin-h">
            <h3 id="admin-h">Admin actions</h3>
            {!isAdmin && <p className="muted">Admin role required.</p>}
            <div className="action-row">
              {d.session_ref && (
                <>
                  <button
                    type="button"
                    className="btn"
                    disabled={!isAdmin || busy}
                    onClick={() =>
                      ask({
                        path: `/sessions/${encodeURIComponent(d.session_ref ?? "")}/revoke`,
                        title: `Revoke session ${d.session_ref}?`,
                      })
                    }
                  >
                    Revoke session
                  </button>
                  <button
                    type="button"
                    className="btn"
                    disabled={!isAdmin || busy}
                    onClick={() =>
                      ask({
                        path: `/sessions/${encodeURIComponent(d.session_ref ?? "")}/unblock`,
                        title: `Unblock session ${d.session_ref}?`,
                      })
                    }
                  >
                    Unblock session
                  </button>
                </>
              )}
              {d.user_id && (
                <button
                  type="button"
                  className="btn"
                  disabled={!isAdmin || busy}
                  onClick={() =>
                    ask({
                      path: `/users/${encodeURIComponent(d.user_id ?? "")}/unblock`,
                      title: `Unblock user ${d.user_id}?`,
                    })
                  }
                >
                  Unblock user
                </button>
              )}
              <button type="button" className="btn" disabled={!isAdmin || busy} onClick={() => void feedback("confirmed")}>
                Confirm
              </button>
              <button
                type="button"
                className="btn"
                disabled={!isAdmin || busy}
                onClick={() => void feedback("false_positive")}
              >
                Mark false positive
              </button>
            </div>
            <p className="muted">Recorded only. Does not allow or train.</p>
          </section>
        </div>
      )}

      {notice && (
        <p className={notice.ok ? "banner" : "error"} role="status" aria-live="polite">
          {notice.text}
        </p>
      )}

      <ConfirmDialog
        open={pending !== null}
        title={pending?.title ?? ""}
        confirmLabel="Confirm"
        busy={busy}
        disabled={reason.trim() === ""}
        onCancel={() => setPending(null)}
        onConfirm={() => {
          if (pending) void runAction(pending, reason.trim());
        }}
      >
        <label className="field">
          <span>Reason (required)</span>
          <textarea value={reason} maxLength={500} required onChange={(e) => setReason(e.target.value)} />
        </label>
      </ConfirmDialog>
    </aside>
  );
}

function errorText(err: unknown): string {
  if (err instanceof ApiError && err.status === 403) return "Admin role required.";
  if (err instanceof ApiError) return err.message;
  return "Request failed.";
}
