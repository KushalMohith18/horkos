import { useEffect, useRef, useState, type ReactNode, type PointerEvent as ReactPointerEvent } from "react";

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
 * SpotlightCard (inspired by reactbits.dev/components/spotlight-card)
 * Dark NOC surface card with crisp pointer-tracking cyan/cobalt illumination.
 */
export function SpotlightCard({
  className = "",
  accent,
  children,
}: {
  className?: string;
  accent?: string;
  children: ReactNode;
}) {
  const ref = useRef<HTMLDivElement>(null);

  function handleMove(e: ReactPointerEvent<HTMLDivElement>) {
    const el = ref.current;
    if (!el || prefersReducedMotion()) return;
    const rect = el.getBoundingClientRect();
    el.style.setProperty("--mx", `${e.clientX - rect.left}px`);
    el.style.setProperty("--my", `${e.clientY - rect.top}px`);
  }

  const accentCls = accent ? `rb-accent-${accent}` : "";
  return (
    <div
      ref={ref}
      className={`card rb-spotlight ${accentCls} ${className}`.trim()}
      onPointerMove={handleMove}
    >
      {children}
    </div>
  );
}

/**
 * BlurText (inspired by reactbits.dev/text-animations/blur-text)
 * One-shot crisp blur-to-sharp entrance for page headings.
 */
export function BlurText({
  text,
  className = "",
}: {
  text: string;
  className?: string;
}) {
  return <span className={`rb-blur-text ${className}`.trim()}>{text}</span>;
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

/**
 * NetworkMesh (inspired by reactbits.dev backgrounds — DotGrid / node-packet mesh)
 * Renders a restrained, low-contrast animated API topology mesh for the NOC backdrop/login.
 */
export function NetworkMesh({ density = 26, className = "" }: { density?: number; className?: string }) {
  const canvasRef = useRef<HTMLCanvasElement>(null);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext("2d");
    if (!ctx) return;

    let raf = 0;
    const reduced = prefersReducedMotion();
    let width = 0;
    let height = 0;

    interface NodePt {
      x: number;
      y: number;
      vx: number;
      vy: number;
      r: number;
    }

    const nodes: NodePt[] = [];

    const resize = () => {
      const dpr = Math.min(window.devicePixelRatio || 1, 2);
      width = canvas.clientWidth;
      height = canvas.clientHeight;
      canvas.width = Math.max(1, Math.floor(width * dpr));
      canvas.height = Math.max(1, Math.floor(height * dpr));
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    };

    resize();
    for (let i = 0; i < density; i++) {
      nodes.push({
        x: Math.random() * width,
        y: Math.random() * height,
        vx: (Math.random() - 0.5) * 0.28,
        vy: (Math.random() - 0.5) * 0.28,
        r: i % 5 === 0 ? 2.2 : 1.3,
      });
    }

    const MAX_DIST = 148;
    const draw = () => {
      ctx.clearRect(0, 0, width, height);

      for (let i = 0; i < nodes.length; i++) {
        const a = nodes[i];
        if (!reduced) {
          a.x += a.vx;
          a.y += a.vy;
          if (a.x < 0 || a.x > width) a.vx *= -1;
          if (a.y < 0 || a.y > height) a.vy *= -1;
        }

        for (let j = i + 1; j < nodes.length; j++) {
          const b = nodes[j];
          const dx = a.x - b.x;
          const dy = a.y - b.y;
          const dist = Math.hypot(dx, dy);
          if (dist < MAX_DIST) {
            const alpha = (1 - dist / MAX_DIST) * 0.16;
            ctx.strokeStyle = `rgba(56, 189, 248, ${alpha.toFixed(3)})`;
            ctx.lineWidth = 1;
            ctx.beginPath();
            ctx.moveTo(a.x, a.y);
            ctx.lineTo(b.x, b.y);
            ctx.stroke();
          }
        }
      }

      for (const n of nodes) {
        ctx.fillStyle = n.r > 2 ? "rgba(56, 189, 248, 0.55)" : "rgba(148, 163, 184, 0.38)";
        ctx.beginPath();
        ctx.arc(n.x, n.y, n.r, 0, Math.PI * 2);
        ctx.fill();
      }

      if (!reduced) raf = requestAnimationFrame(draw);
    };

    draw();
    // Resizing clears the canvas; without an animation loop it has to be drawn again.
    const onResize = () => {
      resize();
      if (reduced) draw();
    };
    window.addEventListener("resize", onResize);
    return () => {
      if (raf) cancelAnimationFrame(raf);
      window.removeEventListener("resize", onResize);
    };
  }, [density]);

  return <canvas ref={canvasRef} className={`rb-network-mesh ${className}`.trim()} aria-hidden="true" />;
}
