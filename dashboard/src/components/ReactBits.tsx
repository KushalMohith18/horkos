import { useEffect, useRef, useState } from "react";

const EASE_OUT_EXPO = (t: number) => (t === 1 ? 1 : 1 - Math.pow(2, -10 * t));

function prefersReducedMotion(): boolean {
  if (typeof window === "undefined" || !window.matchMedia) return false;
  return window.matchMedia("(prefers-reduced-motion: reduce)").matches;
}

/**
 * CountUp (inspired by reactbits.dev/text-animations/count-up)
 * Smoothly tweens numeric metric values using tabular-nums and respects reduced motion.
 */
export function CountUp({
  value,
  duration = 520,
}: {
  value: number;
  duration?: number;
}) {
  const [display, setDisplay] = useState(value);
  const fromRef = useRef(value);
  const rafRef = useRef<number | null>(null);

  useEffect(() => {
    const startVal = fromRef.current;
    const endVal = value;
    if (startVal === endVal) return;

    if (prefersReducedMotion()) {
      fromRef.current = endVal;
      setDisplay(endVal);
      return;
    }

    const startTime = performance.now();
    const tick = (now: number) => {
      const elapsed = now - startTime;
      const progress = Math.min(1, elapsed / duration);
      const eased = EASE_OUT_EXPO(progress);
      setDisplay(Math.round(startVal + (endVal - startVal) * eased));
      if (progress < 1) {
        rafRef.current = requestAnimationFrame(tick);
      } else {
        fromRef.current = endVal;
      }
    };

    rafRef.current = requestAnimationFrame(tick);
    return () => {
      if (rafRef.current !== null) cancelAnimationFrame(rafRef.current);
      fromRef.current = endVal;
    };
  }, [value, duration]);

  return <span className="rb-countup">{display.toLocaleString()}</span>;
}

/**
 * CountBadge — compact monospace counter chip for nav and section headers.
 */
export function CountBadge({ count, label }: { count: number; label?: string }) {
  return (
    <span className="rb-count-badge">
      {/* aria-label is not allowed on a plain span: screen readers get hidden text instead. */}
      {label ? <><span aria-hidden="true">{count}</span><span className="sr-only">{label}</span></> : count}
    </span>
  );
}
