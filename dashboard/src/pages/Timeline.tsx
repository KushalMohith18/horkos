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
import { ConnectionLost, LoadError, Skeleton } from "./ui";
import { Icon } from "./Icon";
import { BlurText, CountUp, SpotlightCard } from "../components/ReactBits";

const ORDER: Decision[] = ["allow", "flag", "would_block", "block", "revoke"];
const POLL_MS = 1000; // worst case shows an event 1 s after it is stored, plus the request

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

// A second cue besides colour (NFR-10). Allowed stays solid.
const PATTERNS: Partial<Record<Decision, string>> = {
  flag: "M-2 2L2-2M0 8L8 0M6 10L10 6", // diagonal
  would_block: "M0 4H8", // horizontal
  block: "M4 0V8", // vertical
  revoke: "M0 4H8M4 0V8", // grid
};

function patternFill(key: Decision) {
  return PATTERNS[key] ? `url(#pattern-${key})` : "none";
}

function StackedChart({ buckets }: { buckets: TimelineBucket[] }) {
  const [hovered, setHovered] = useState<number | null>(null);
  const width = 600;
  const height = 200;
  const max = Math.max(1, ...buckets.map(bucketTotal));
  const slot = buckets.length ? width / buckets.length : width;
  const totals = ORDER.map((key) => `${DECISION_INFO[key].label} ${buckets.reduce((s, b) => s + b[key], 0)}`);
  const activeBucket = hovered !== null ? buckets[hovered] : null;

  return (
    <figure className="chart">
      <svg viewBox={`0 0 ${width} ${height}`} role="img" aria-label={`Last hour, all buckets: ${totals.join(", ")}.`} preserveAspectRatio="none">
        <defs>
          {ORDER.map((key) =>
            PATTERNS[key] ? (
              <pattern key={key} id={`pattern-${key}`} width="8" height="8" patternUnits="userSpaceOnUse">
                <path d={PATTERNS[key]} fill="none" stroke="#ffffff" strokeWidth="2" />
              </pattern>
            ) : null,
          )}
        </defs>
        {buckets.map((bucket, i) => {
          let y = height;
          return (
            <g
              key={bucket.ts}
              onPointerEnter={() => setHovered(i)}
              onPointerLeave={() => setHovered((prev) => (prev === i ? null : prev))}
            >
              {ORDER.map((key) => {
                const h = (bucket[key] / max) * height;
                y -= h;
                return h > 0 ? (
                  <g key={`${i}-${key}`}>
                    <rect className={`seg seg-${key}`} x={i * slot + 8} y={y} width={slot - 16} height={h} />
                    <rect fill={patternFill(key)} x={i * slot + 8} y={y} width={slot - 16} height={h} />
                  </g>
                ) : null;
              })}
              <rect x={i * slot} y={0} width={slot} height={height} fill="transparent" />
            </g>
          );
        })}
      </svg>
      {activeBucket && (
        <div className="chart-tooltip-bar" role="status" aria-live="polite">
          <span className="chart-tooltip-time">{formatTime(activeBucket.ts)}</span>
          {ORDER.map((key) => (
            <span key={key} className="chart-tooltip-pill">
              <Icon name={DECISION_INFO[key].icon} /> {DECISION_INFO[key].label}: {activeBucket[key]}
            </span>
          ))}
        </div>
      )}
      {/* HTML text, not SVG text: the SVG is stretched to the container width. */}
      <p className="chart-axis muted">
        {buckets.length > 0 ? (
          <>
            <time dateTime={isoTime(buckets[0].ts)}>{formatTime(buckets[0].ts)}</time>
            <time dateTime={isoTime(buckets[buckets.length - 1].ts)}>{formatTime(buckets[buckets.length - 1].ts)}</time>
          </>
        ) : null}
        <span className="chart-max">Max {Math.max(0, ...buckets.map(bucketTotal))} per 10 minutes</span>
      </p>
      <ul className="legend">
        {ORDER.map((key) => (
          <li key={key}>
            <svg className="swatch" aria-hidden="true">
              <rect className={`seg-${key}`} width="100%" height="100%" />
              <rect fill={patternFill(key)} width="100%" height="100%" />
            </svg> <Icon name={DECISION_INFO[key].icon} />{" "}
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

function CountCards({ summary, loading }: { summary: Summary | null; loading: boolean }) {
  const value = (n: number | undefined) =>
    loading ? <span className="skeleton" aria-hidden="true" /> : n === undefined ? "\u2014" : <CountUp value={n} />;
  return (
    <section className="cards" aria-label="Counts in the last 60 minutes">
      {ORDER.map((key) => (
        <SpotlightCard key={key} accent={key} className="count">
          <DecisionTag decision={key} />
          <p className="count-value">{value(summary?.totals[key])}</p>
        </SpotlightCard>
      ))}
      <SpotlightCard accent="incidents" className="count">
        <span className="tag d-neutral">
          <Icon name="warning" /> Open incidents
        </span>
        <p className="count-value">{value(summary?.open_incidents)}</p>
      </SpotlightCard>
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
      <span className="count-chip" aria-hidden="true">x{count}</span>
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
  // A snapshot keeps its own cursor: "Load older" must continue from the rows on screen, not from the live page.
  const [frozen, setFrozen] = useState<EventList | null>(null);

  const ms = paused ? 0 : POLL_MS;
  const filters = filterQuery(decision, user);

  const summary = usePoll(() => api<Summary>("GET", "/summary?minutes=60"), ms);
  const timeline = usePoll(() => api<TimelineData>("GET", "/timeline?minutes=60&bucket=10"), ms);
  const events = usePoll(
    () => api<EventList>("GET", `/events?limit=50${filters}`).then((list) => ({ ...list, filters })),
    ms,
  );
  // Bumped on every filter change so a late "Load older" answer is dropped.
  const filterGen = useRef(0);

  // Rows fetched under a previous filter are never shown (or frozen) under the new one.
  const current = events.data?.filters === filters ? events.data : null;
  const loaded = current !== null;
  const liveItems = current?.items ?? [];
  const liveRef = useRef(current);
  liveRef.current = current;

  const holding = focusHold || pointerHold || loadingOlder || older.length > 0;

  // Freeze the visible rows while the user is in the table or has loaded older rows.
  useEffect(() => {
    if (!holding) setFrozen(null);
    else if (loaded) setFrozen((prev) => prev ?? liveRef.current);
  }, [holding, loaded]);

  // A filter change starts a fresh list.
  const firstRun = useRef(true);
  useEffect(() => {
    if (firstRun.current) {
      firstRun.current = false;
      return;
    }
    filterGen.current++;
    setLoadingOlder(false);
    setOlder([]);
    setOlderCursor(undefined);
    setOlderError(null);
    setFrozen(null);
    void events.reload();
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [decision, user]);

  // The first cursor is only valid once the list on screen belongs to the current filter.
  const firstCursor = (frozen ?? current)?.next ?? null;
  const cursor = olderCursor !== undefined ? olderCursor : firstCursor;

  const visible = useMemo(() => {
    const base = frozen?.items ?? liveItems;
    const seen = new Set<string>();
    return [...base, ...older].filter((e) => (seen.has(e.id) ? false : (seen.add(e.id), true)));
  }, [frozen, liveItems, older]);

  const frozenIds = new Set((frozen?.items ?? []).map((e) => e.id));
  const newCount = frozen ? liveItems.filter((e) => !frozenIds.has(e.id)).length : 0;

  function showNew() {
    if (!current) return;
    const bottom = current.items[current.items.length - 1];
    // Same (ts, id) order as the server's paging.
    const isOlder = (e: EventItem) => e.ts < bottom.ts || (e.ts === bottom.ts && e.id < bottom.id);
    const top = frozen?.items[0];
    if (older.length > 0 && current.next !== null && top && !isOlder(top)) {
      // The latest page reaches the rows on screen: keep those that fell off it.
      setFrozen({ ...current, items: [...current.items, ...frozen.items.filter(isOlder)] });
      return;
    }
    // Otherwise there may be a gap: restart from the latest page, whose cursor leads to everything older.
    filterGen.current++;
    setLoadingOlder(false);
    setOlder([]);
    setOlderCursor(undefined);
    setFrozen(current);
  }

  async function loadOlder() {
    if (!cursor) return;
    setFrozen((prev) => prev ?? current);
    setLoadingOlder(true);
    setOlderError(null);
    const gen = filterGen.current;
    try {
      const page = await api<EventList>(
        "GET",
        `/events?limit=50${filters}&before=${encodeURIComponent(cursor)}`,
      );
      if (gen !== filterGen.current) return;
      setOlder((prev) => [...prev, ...page.items]);
      setOlderCursor(page.next);
    } catch {
      if (gen === filterGen.current) setOlderError("Could not load older events. Try again.");
    } finally {
      if (gen === filterGen.current) setLoadingOlder(false);
    }
  }

  const filtersActive = decision !== "" || user.trim() !== "";
  const eventsFailed = events.error != null && current == null;
  // Report the age of the oldest data whose refresh is failing, not of a poll that still works.
  const staleSince = [events, timeline, summary].flatMap((p) =>
    p.error != null && p.updatedAt != null ? [p.updatedAt] : [],
  );

  return (
    <section aria-labelledby="timeline-title" className="page">
      <h1 id="timeline-title" className="page-title">
        <BlurText text="Timeline" />
      </h1>

      {summary.error != null && summary.data == null ? (
        <LoadError message="Could not load events." onRetry={() => void summary.reload()} />
      ) : null}

      <ConnectionLost since={staleSince.length > 0 ? formatTime(Math.floor(Math.min(...staleSince) / 1000)) : null} />

      <CountCards summary={summary.data} loading={!summary.data && !summary.error} />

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
          <LoadError message="Could not load events." onRetry={() => void timeline.reload()} />
        ) : (
          <Skeleton label="Loading chart..." />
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
            <input value={user} maxLength={64} onChange={(e) => setUser(e.target.value)} autoComplete="off" />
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
            <button type="button" className="btn" onClick={showNew}>
              {newCount} new events, show
            </button>
          </p>
        )}

        {eventsFailed ? (
          <LoadError message="Could not load events." onRetry={() => void events.reload()} />
        ) : current == null ? (
          <Skeleton label="Loading events..." />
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
              // Keep the rows while the drawer is open, so its opener still exists on close.
              if (selected === null && !e.currentTarget.contains(e.relatedTarget as Node | null)) setFocusHold(false);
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
                  <tr
                    key={e.id}
                    className={`event-row event-row-${e.decision}`}
                    onClick={(ev) => {
                      // A click on a cell (or Safari on the button) leaves focus behind; the drawer returns it here.
                      ev.currentTarget.querySelector("button")?.focus();
                      setSelected(e.id);
                    }}
                  >
                    <td>
                      <button type="button" className="link-btn">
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
