import { useEffect, useMemo, useRef, useState } from "react";
import { api } from "../api";
import { usePoll } from "../usePoll";
import {
  DECISION_INFO,
  REASON_INFO,
  formatTime,
  isoTime,
  type Decision,
  type EventItem,
  type EventList,
  type Me,
  type Summary,
  type Timeline as TimelineData,
  type TimelineBucket,
} from "../types";
import Drawer, { DecisionTag } from "./Drawer";

const ORDER: Decision[] = ["allow", "flag", "would_block", "block", "revoke"];
const POLL_MS = 2000;

function filterQuery(decision: string, user: string): string {
  const params = new URLSearchParams();
  if (decision) params.set("decision", decision);
  if (user.trim()) params.set("user", user.trim());
  const text = params.toString();
  return text ? `&${text}` : "";
}

function bucketTotal(bucket: TimelineBucket): number {
  return ORDER.reduce((sum, key) => sum + bucket[key], 0);
}

function StackedChart({ buckets }: { buckets: TimelineBucket[] }) {
  const width = 600;
  const height = 200;
  const max = Math.max(1, ...buckets.map(bucketTotal));
  const slot = buckets.length ? width / buckets.length : width;
  const totals = ORDER.map((key) => `${DECISION_INFO[key].label} ${buckets.reduce((s, b) => s + b[key], 0)}`);

  return (
    <figure className="chart">
      <svg viewBox={`0 0 ${width} ${height}`} role="img" aria-label={`Last hour, all buckets: ${totals.join(", ")}.`} preserveAspectRatio="none">
        {buckets.map((bucket, i) => {
          let y = height;
          return ORDER.map((key) => {
            const h = (bucket[key] / max) * height;
            y -= h;
            return h > 0 ? (
              <rect key={`${i}-${key}`} className={`seg seg-${key}`} x={i * slot + 8} y={y} width={slot - 16} height={h} />
            ) : null;
          });
        })}
      </svg>
      <ul className="legend">
        {ORDER.map((key) => (
          <li key={key}>
            <span className={`swatch seg-${key}`} aria-hidden="true" /> <span aria-hidden="true">{DECISION_INFO[key].icon}</span>{" "}
            {DECISION_INFO[key].label}
          </li>
        ))}
      </ul>
      <figcaption className="muted">Counts per 10 minutes, last 60 minutes. Same numbers as the table option.</figcaption>
    </figure>
  );
}

function BucketTable({ buckets }: { buckets: TimelineBucket[] }) {
  return (
    <table className="table">
      <thead>
        <tr>
          <th scope="col">Time</th>
          {ORDER.map((key) => (
            <th key={key} scope="col">
              {DECISION_INFO[key].label}
            </th>
          ))}
        </tr>
      </thead>
      <tbody>
        {buckets.map((b) => (
          <tr key={b.ts}>
            <td>
              <time dateTime={isoTime(b.ts)}>{formatTime(b.ts)}</time>
            </td>
            {ORDER.map((key) => (
              <td key={key}>{b[key]}</td>
            ))}
          </tr>
        ))}
      </tbody>
    </table>
  );
}

function CountCards({ summary }: { summary: Summary | null }) {
  return (
    <section className="cards" aria-label="Counts in the last 60 minutes">
      {ORDER.map((key) => (
        <div key={key} className="card count">
          <DecisionTag decision={key} />
          <p className="count-value">{summary ? summary.totals[key] : "\u2014"}</p>
        </div>
      ))}
      <div className="card count">
        <span className="tag d-flag">
          <span aria-hidden="true">{"\u26A0"}</span> Open incidents
        </span>
        <p className="count-value">{summary ? summary.open_incidents : "\u2014"}</p>
      </div>
    </section>
  );
}

function reasonLabels(codes: string[]): string {
  if (codes.length === 0) return "\u2014";
  return codes.map((c) => REASON_INFO[c]?.label ?? c).join(", ");
}

function countCell(count: number) {
  if (count <= 1) return count;
  return (
    <>
      <span aria-hidden="true">x{count}</span>
      <span className="sr-only">{count} similar events</span>
    </>
  );
}

export default function Timeline({ me }: { me: Me }) {
  const [paused, setPaused] = useState(false);
  const [decision, setDecision] = useState("");
  const [user, setUser] = useState("");
  const [showTable, setShowTable] = useState(false);
  const [selected, setSelected] = useState<string | null>(null);
  const [focusHold, setFocusHold] = useState(false);
  const [pointerHold, setPointerHold] = useState(false);
  const [older, setOlder] = useState<EventItem[]>([]);
  const [olderCursor, setOlderCursor] = useState<string | null | undefined>(undefined);
  const [loadingOlder, setLoadingOlder] = useState(false);
  const [olderError, setOlderError] = useState<string | null>(null);
  const [frozen, setFrozen] = useState<EventItem[] | null>(null);

  const ms = paused ? 0 : POLL_MS;
  const filters = filterQuery(decision, user);

  const summary = usePoll(() => api<Summary>("GET", "/summary?minutes=60"), ms);
  const timeline = usePoll(() => api<TimelineData>("GET", "/timeline?minutes=60&bucket=10"), ms);
  const events = usePoll(() => api<EventList>("GET", `/events?limit=50${filters}`), ms);

  const liveItems = events.data?.items ?? [];
  const liveRef = useRef(liveItems);
  liveRef.current = liveItems;

  const holding = focusHold || pointerHold || older.length > 0;

  // Freeze the visible rows while the user is in the table or has loaded older rows.
  useEffect(() => {
    if (holding) {
      setFrozen((prev) => prev ?? liveRef.current);
    } else {
      setFrozen(null);
    }
  }, [holding]);

  // A filter change starts a fresh list.
  const firstRun = useRef(true);
  useEffect(() => {
    if (firstRun.current) {
      firstRun.current = false;
      return;
    }
    setOlder([]);
    setOlderCursor(undefined);
    setOlderError(null);
    setFrozen(null);
    void events.reload();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [decision, user]);

  const cursor = olderCursor !== undefined ? olderCursor : (events.data?.next ?? null);

  const visible = useMemo(() => {
    const base = frozen ?? liveItems;
    const seen = new Set<string>();
    return [...base, ...older].filter((e) => (seen.has(e.id) ? false : (seen.add(e.id), true)));
  }, [frozen, liveItems, older]);

  const frozenIds = new Set((frozen ?? []).map((e) => e.id));
  const newCount = frozen ? liveItems.filter((e) => !frozenIds.has(e.id)).length : 0;

  async function loadOlder() {
    if (!cursor) return;
    setLoadingOlder(true);
    setOlderError(null);
    try {
      const page = await api<EventList>(
        "GET",
        `/events?limit=50${filters}&before=${encodeURIComponent(cursor)}`,
      );
      setOlder((prev) => [...prev, ...page.items]);
      setOlderCursor(page.next);
    } catch {
      setOlderError("Could not load older events. Try again.");
    } finally {
      setLoadingOlder(false);
    }
  }

  const filtersActive = decision !== "" || user.trim() !== "";
  const eventsFailed = events.error != null && events.data == null;
  const eventsStale = events.error != null && events.data != null;

  return (
    <section aria-labelledby="timeline-title" className="page">
      <h1 id="timeline-title" className="page-title">
        Timeline
      </h1>

      {summary.error != null && summary.data == null ? (
        <p className="error" role="alert">
          Could not load events.{" "}
          <button type="button" className="btn" onClick={() => void summary.reload()}>
            Retry
          </button>
        </p>
      ) : null}

      {(eventsStale || (summary.error != null && summary.data != null)) && (
        <p className="banner" role="status">
          Connection lost. Showing data from {formatTime(Math.floor((events.updatedAt ?? summary.updatedAt ?? Date.now()) / 1000))}.
        </p>
      )}

      <CountCards summary={summary.data} />

      <div className="card">
        <div className="row-between">
          <h2 className="section-title">Last 60 minutes</h2>
          <div className="row">
            <button type="button" className="btn" aria-pressed={showTable} onClick={() => setShowTable((v) => !v)}>
              {showTable ? "Show as chart" : "Show as table"}
            </button>
            <button type="button" className="btn" aria-pressed={paused} onClick={() => setPaused((v) => !v)}>
              {paused ? "Resume updates" : "Pause updates"}
            </button>
          </div>
        </div>
        {timeline.data ? (
          showTable ? (
            <BucketTable buckets={timeline.data.buckets} />
          ) : (
            <StackedChart buckets={timeline.data.buckets} />
          )
        ) : timeline.error != null ? (
          <p className="error" role="alert">
            Could not load events.{" "}
            <button type="button" className="btn" onClick={() => void timeline.reload()}>
              Retry
            </button>
          </p>
        ) : (
          <p role="status">Loading chart...</p>
        )}
      </div>

      <div className="card">
        <form className="filters" onSubmit={(e) => e.preventDefault()} aria-label="Filter events">
          <label className="field">
            <span>Decision</span>
            <select value={decision} onChange={(e) => setDecision(e.target.value)}>
              <option value="">All decisions</option>
              {ORDER.map((key) => (
                <option key={key} value={key}>
                  {DECISION_INFO[key].label}
                </option>
              ))}
            </select>
          </label>
          <label className="field">
            <span>User ID</span>
            <input value={user} onChange={(e) => setUser(e.target.value)} autoComplete="off" />
          </label>
          <button
            type="button"
            className="btn"
            disabled={!filtersActive}
            onClick={() => {
              setDecision("");
              setUser("");
            }}
          >
            Clear
          </button>
        </form>

        {newCount > 0 && (
          <p className="new-events" role="status" aria-live="polite">
            <button type="button" className="btn" onClick={() => setFrozen(liveRef.current)}>
              {newCount} new events, show
            </button>
          </p>
        )}

        {eventsFailed ? (
          <p className="error" role="alert">
            Could not load events.{" "}
            <button type="button" className="btn" onClick={() => void events.reload()}>
              Retry
            </button>
          </p>
        ) : events.data == null ? (
          <p role="status">Loading events...</p>
        ) : visible.length === 0 ? (
          <div>
            <p>{filtersActive ? "No events match." : "No events in the last 60 minutes."}</p>
            {filtersActive && (
              <button
                type="button"
                className="btn"
                onClick={() => {
                  setDecision("");
                  setUser("");
                }}
              >
                Clear
              </button>
            )}
          </div>
        ) : (
          <div
            className="table-wrap"
            onFocus={() => setFocusHold(true)}
            onBlur={(e) => {
              if (!e.currentTarget.contains(e.relatedTarget as Node | null)) setFocusHold(false);
            }}
            onPointerEnter={() => setPointerHold(true)}
            onPointerLeave={() => setPointerHold(false)}
          >
            <table className="table">
              <thead>
                <tr>
                  <th scope="col">Time</th>
                  <th scope="col">Decision</th>
                  <th scope="col">User</th>
                  <th scope="col">Operation</th>
                  <th scope="col">Reason</th>
                  <th scope="col">Status</th>
                  <th scope="col">Count</th>
                </tr>
              </thead>
              <tbody>
                {visible.map((e) => (
                  <tr key={e.id} onClick={() => setSelected(e.id)}>
                    <td>
                      <button type="button" className="link-btn" onClick={() => setSelected(e.id)}>
                        <time dateTime={isoTime(e.ts)}>{formatTime(e.ts)}</time>
                      </button>
                    </td>
                    <td>
                      <DecisionTag decision={e.decision} />
                    </td>
                    <td className="mono">{e.user_id ?? "\u2014"}</td>
                    <td className="mono">{e.operation}</td>
                    <td>{reasonLabels(e.reasons)}</td>
                    <td>{e.status ?? "\u2014"}</td>
                    <td>{countCell(e.count)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        {olderError && (
          <p className="error" role="alert">
            {olderError}
          </p>
        )}
        {cursor && events.data != null && (
          <button type="button" className="btn" disabled={loadingOlder} onClick={() => void loadOlder()}>
            {loadingOlder ? "Loading..." : "Load older"}
          </button>
        )}
      </div>

      {selected && <Drawer key={selected} id={selected} me={me} onClose={() => setSelected(null)} />}
    </section>
  );
}
