import { useEffect, useRef, useState } from "react";
import { ADMIN_REQUIRED, ConfirmDialog, LoadError, UNKNOWN_OUTCOME, isAdminRefusal, unknownOutcome } from "./ui";
import { Icon } from "./Icon";
import { api, ApiError } from "../api";
import { usePoll } from "../usePoll";
import {
  DECISION_INFO,
  REASON_INFO,
  REFUSED_BY,
  STATUS_MEANING,
  formatTime,
  isoTime,
  type Decision,
  type AccessList,
  type EventDetail,
  type Me,
  type Severity,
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

const SEVERITY = {
  high: { label: "High", icon: "bang" },
  medium: { label: "Medium", icon: "warning" },
  low: { label: "Low", icon: "minus" },
} as const;

export function SeverityTag({ severity }: { severity?: Severity }) {
  if (!severity) return null;
  const info = SEVERITY[severity];
  return (
    <span className={`sev sev-${severity}`}>
      <Icon name={info.icon} /> {info.label}
    </span>
  );
}

const sentence = (text: string) => (/[.!?]$/.test(text) ? text : `${text}.`);

// The verdict in one sentence. Every part is an event string: rendered as text only.
function verdict(d: EventDetail): string {
  const who = d.user_id ? `${d.user_id}${d.role ? ` (${d.role})` : ""}` : "An unknown caller";
  const why = (d.messages ?? []).map(sentence).join(" ") || d.reasons.join(", ");
  const start = `${who} called ${d.operation}.`;
  if (d.decision === "block" || d.decision === "revoke") {
    return `${start} Refused${d.status === null ? "" : ` with ${d.status}`}: ${why}`;
  }
  if (d.decision === "would_block") {
    return `${start} Forwarded in alert mode. Block mode would have refused it. ${why}`;
  }
  return d.decision === "flag" ? `${start} Allowed and flagged. ${why}` : `${start} Allowed.`;
}

// The current access rule of this operation, which may differ from the one in force at event time.
function RuleNow({ operation }: { operation: string }) {
  const rules = usePoll(() => api<AccessList>("GET", "/access-rules"), 0);
  const row = rules.data?.items?.find((r) => r.operation === operation);
  return (
    <section aria-labelledby="rule-h">
      <h3 id="rule-h">Rule on this operation now</h3>
      {!rules.data ? (
        <p className="muted">{rules.error != null ? "Could not load the rule." : "Loading rule..."}</p>
      ) : !row ? (
        <p className="muted">No rule for this operation</p>
      ) : (
        <dl className="facts">
          {row.approved === false && (
            <>
              <dt>State</dt>
              <dd>unapproved draft</dd>
            </>
          )}
          <dt>Object</dt>
          <dd className="mono">
            {row.object_refs?.length
              ? row.object_refs.map((ref) => `${ref.type}, ${ref.location} ${ref.name}`).join("; ")
              : "None"}
          </dd>
          <dt>Allowed roles</dt>
          <dd>{row.roles?.join(", ") || "None"}</dd>
          <dt>Admin, any object</dt>
          <dd>{row.admin_any_object ? "Yes" : "No"}</dd>
          <dt>Limit per minute</dt>
          <dd>{row.rate_limit_per_min ?? "None"}</dd>
        </dl>
      )}
    </section>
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
  // The server's next step per reason code. If it fails to load, REASON_INFO stands in.
  const guidance = usePoll(
    () => api<{ items?: { code: string; suggestion: string }[] }>("GET", "/guidance/reasons"),
    0,
  );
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
          <section aria-label="Decision" className="verdict">
            <p className="verdict-head">
              <DecisionTag decision={d.decision} />
              <SeverityTag severity={d.severity} />
              <span>
                {d.decision === "would_block" ? "API answered" : "Status"}{" "}
                {d.status === null ? "not sent" : d.status}
                {d.status !== null && STATUS_MEANING[d.status] ? `, ${STATUS_MEANING[d.status]}` : ""}
              </span>
              <time dateTime={isoTime(d.ts)}>{formatTime(d.ts)}</time>
            </p>
            <p className="verdict-sentence">{verdict(d)}</p>
            <p className="muted">Mode: {d.mode === "alert" ? "Alert" : "Block"}</p>
          </section>

          <section aria-labelledby="what-h">
            <h3 id="what-h">{d.decision === "block" || d.decision === "revoke" ? "Why it was refused" : "What the checks found"}</h3>
            {d.reasons.length === 0 && <p>No issue found.</p>}
            {d.reasons.map((code, i) => (
              <div className="why" key={code}>
                <p>
                  <strong>{d.messages?.[i] ?? REASON_INFO[code]?.label ?? code}</strong> <span className="mono muted">{code}</span>
                </p>
                <dl className="facts">
                  <dt>{(d.decision === "block" || d.decision === "revoke") && code !== "DEVICE_CHANGED" ? "Refused by" : "Check"}</dt>
                  <dd>{REFUSED_BY[code] ?? "Not known"}</dd>
                  <dt>What to do next</dt>
                  <dd>
                    {guidance.data?.items?.find((g) => g.code === code)?.suggestion ?? REASON_INFO[code]?.check ?? "Review the event."}
                  </dd>
                </dl>
              </div>
            ))}
            <dl className="facts">
              <dt>Operation</dt>
              <dd className="mono">{d.operation}</dd>
              <dt>Object ID</dt>
              <dd className="mono">{d.object_id ?? "Not recorded"}</dd>
              <dt>Action taken</dt>
              <dd>{d.action}</dd>
            </dl>
          </section>

          <RuleNow operation={d.operation} />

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
              <dd>
                {d.snapshot.owner_match === true
                  ? "Yes"
                  : d.snapshot.owner_match === false
                    ? "The caller does not own the object"
                    : "Not checked"}
              </dd>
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
          </section>

          <section aria-labelledby="admin-h" className="drawer-actions">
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
            {notice && (
              <p className={notice.ok ? "banner" : "error"} role="status" aria-live="polite">
                {notice.text}
              </p>
            )}
          </section>
        </div>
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
