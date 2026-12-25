import { useEffect, useRef, useState } from "react";
import { ADMIN_REQUIRED, ConfirmDialog, LoadError, UNKNOWN_OUTCOME, isAdminRefusal, unknownOutcome } from "./ui";
import { Icon } from "./Icon";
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
      <Icon name={info.icon} /> {info.label}
    </span>
  );
}

// Each reason code with the server's sentence for it. The server sends one per code it knows, in order.
export function Reasons({ codes, messages }: { codes: string[]; messages?: string[] }) {
  if (codes.length === 0) return <>{"\u2014"}</>;
  return (
    <ul className="reasons">
      {codes.map((code, i) => (
        <li key={code}>
          <strong>{REASON_INFO[code]?.label ?? code}</strong> <span className="mono muted">{code}</span>
          {messages?.[i] && <div>{messages[i]}</div>}
        </li>
      ))}
    </ul>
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
  const panelRef = useRef<HTMLDialogElement>(null);
  const closeRef = useRef<HTMLButtonElement>(null);
  const opener = useRef<Element | null>(null);
  const isAdmin = me.role === "admin";

  useEffect(() => {
    opener.current ??= document.activeElement;
    // A native modal dialog makes the page behind it inert: no focus, no clicks.
    if (!panelRef.current?.open) panelRef.current?.showModal();
    closeRef.current?.focus();
    return () => {
      if (opener.current instanceof HTMLElement) opener.current.focus();
    };
  }, []);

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
      setNotice(failure(err));
      if (unknownOutcome(err)) void detail.reload();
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
      setNotice(failure(err));
      if (unknownOutcome(err)) void detail.reload();
    } finally {
      setBusy(false);
    }
  }

  const d = detail.data;

  return (
    <dialog
      ref={panelRef}
      className="drawer"
      aria-labelledby="drawer-title"
      // React also delivers these from the nested confirm dialog, so check the target.
      onCancel={(e) => {
        if (e.target !== e.currentTarget) return;
        e.preventDefault();
        onClose();
      }}
      onClose={(e) => {
        if (e.target === e.currentTarget) onClose();
      }}
    >
      <header className="drawer-head">
        <h2 id="drawer-title">Event details</h2>
        <button ref={closeRef} type="button" className="btn" onClick={onClose}>
          Close
        </button>
      </header>

      {!d && !detail.error && <p role="status">Loading event...</p>}
      {!d && detail.error != null && (
        <LoadError
          message={detail.error instanceof ApiError && detail.error.status === 404 ? "Event not found." : "Could not load this event."}
          onRetry={() => void detail.reload()}
        />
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
            {d.reasons.length > 0 && <Reasons codes={d.reasons} messages={d.messages} />}
            <dl className="facts">
              <dt>Operation</dt>
              <dd className="mono">{d.operation}</dd>
              <dt>Object ID</dt>
              <dd className="mono">{d.object_id ?? "Not recorded"}</dd>
            </dl>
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
                  <Icon name={DECISION_INFO.revoke.icon} /> Session revoked
                </span>
              </p>
            )}
          </section>

          <section aria-labelledby="chain-h">
            <h3 id="chain-h">Call chain</h3>
            <ol className="chain-rail">
              {d.call_chain.map((op, i) => {
                const current = i === d.call_chain.lastIndexOf(d.operation);
                const unusual = i === d.snapshot.unusual_index;
                const cls = unusual ? "chain-unusual" : current ? "chain-current" : undefined;
                return (
                  <li key={i} className={cls} aria-current={current ? "step" : undefined}>
                    {op}
                    {current ? " (current step)" : ""}
                    {unusual ? " (unusual step)" : ""}
                  </li>
                );
              })}
            </ol>
            {d.snapshot.unusual_step && (
              <p className="warn">
                <Icon name="warning" /> Unusual step: {d.snapshot.unusual_step}
              </p>
            )}
            {d.snapshot.expected_next && <p>Expected next: {d.snapshot.expected_next}</p>}
          </section>

          <section aria-labelledby="evidence-h">
            <h3 id="evidence-h">Evidence</h3>
            <dl className="facts">
              <dt>Owner match</dt>
              <dd>{d.snapshot.owner_match === null ? "Unknown" : d.snapshot.owner_match ? "Yes" : "No"}</dd>
              {d.snapshot.grant_id && (
                <>
                  <dt>Shared grant</dt>
                  <dd>{d.snapshot.grant_id}</dd>
                </>
              )}
              <dt>Claim</dt>
              <dd>{d.claim ? `${d.claim.kind}, ${d.claim.state}` : "None"}</dd>
              <dt>Score</dt>
              <dd>{d.score === null ? "Not scored" : d.score.toFixed(2)}</dd>
              <dt>Latency</dt>
              <dd>{d.latency_ms === null ? "Not measured" : `${Math.round(d.latency_ms)} ms`}</dd>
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
            {!isAdmin && <p className="muted">{ADMIN_REQUIRED}</p>}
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
              {d.claim?.state === "claimed" && (
                <button
                  type="button"
                  className="btn"
                  disabled={!isAdmin || busy}
                  onClick={() =>
                    ask({
                      path: `/claims/${d.claim?.id ?? 0}/release`,
                      title: `Release ${d.claim?.kind} claim ${d.claim?.id}?`,
                    })
                  }
                >
                  Release claim
                </button>
              )}
            </div>
            <div className="action-row">
              <button
                type="button"
                className="btn"
                disabled={!isAdmin || busy}
                aria-describedby="feedback-note"
                onClick={() => void feedback("confirmed")}
              >
                Confirm
              </button>
              <button
                type="button"
                className="btn"
                disabled={!isAdmin || busy}
                aria-describedby="feedback-note"
                onClick={() => void feedback("false_positive")}
              >
                Mark false positive
              </button>
            </div>
            <p id="feedback-note" className="muted">
              Recorded only. Does not allow or train.
            </p>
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
    </dialog>
  );
}

// No answer means the server may have applied the change: say so instead of "Not saved".
function failure(err: unknown): { ok: false; text: string } {
  if (unknownOutcome(err)) return { ok: false, text: UNKNOWN_OUTCOME };
  return { ok: false, text: `Not saved: ${errorText(err)}` };
}

function errorText(err: unknown): string {
  if (isAdminRefusal(err)) return ADMIN_REQUIRED;
  if (err instanceof ApiError) return err.message;
  return "Request failed.";
}
