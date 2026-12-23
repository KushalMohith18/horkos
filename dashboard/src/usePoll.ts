import { useCallback, useEffect, useRef, useState } from "react";

export interface PollState<T> {
  data: T | null;
  error: unknown;
  reload: () => Promise<void>;
  updatedAt: number | null;
}

// Runs fn now and then every `ms` milliseconds. Polling stops while the tab is hidden and
// resumes with an immediate refresh. Pass ms <= 0 to fetch once and not poll.
export function usePoll<T>(fn: () => Promise<T>, ms: number): PollState<T> {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<unknown>(null);
  const [updatedAt, setUpdatedAt] = useState<number | null>(null);
  const fnRef = useRef(fn);
  fnRef.current = fn;

  const seq = useRef(0);
  const inFlight = useRef(0);

  const reload = useCallback(async () => {
    const id = ++seq.current;
    inFlight.current++;
    try {
      const result = await fnRef.current();
      if (id !== seq.current) return;
      setData(result);
      setError(null);
      setUpdatedAt(Date.now());
    } catch (err) {
      if (id === seq.current) setError(err);
    } finally {
      inFlight.current--;
    }
  }, []);

  useEffect(() => {
    let timer: number | undefined;
    const stop = () => {
      if (timer !== undefined) {
        window.clearInterval(timer);
        timer = undefined;
      }
    };
    const start = () => {
      if (ms > 0 && timer === undefined && !document.hidden) {
        // A tick never supersedes a slow request, or its answer would be thrown away.
        timer = window.setInterval(() => {
          if (inFlight.current === 0) void reload();
        }, ms);
      }
    };
    const onVisibility = () => {
      if (document.hidden) {
        stop();
      } else if (ms > 0) {
        void reload();
        start();
      }
    };

    void reload();
    start();
    document.addEventListener("visibilitychange", onVisibility);
    return () => {
      stop();
      document.removeEventListener("visibilitychange", onVisibility);
    };
  }, [ms, reload]);

  return { data, error, reload, updatedAt };
}
