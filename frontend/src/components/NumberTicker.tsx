import { useEffect, useState } from "react";
import { useReducedMotion } from "framer-motion";

interface NumberTickerProps {
  value: number;
  decimals?: number;
  className?: string;
}

export function NumberTicker({ value, decimals = 0, className }: NumberTickerProps) {
  const prefersReduced = useReducedMotion();
  const [shown, setShown] = useState(value);

  useEffect(() => {
    if (prefersReduced) {
      setShown(value);
      return;
    }

    const start = shown;
    const diff = value - start;
    if (Math.abs(diff) < 0.001) return;

    const duration = 380;
    const startTime = performance.now();
    let rafId = 0;

    const step = (now: number) => {
      const t = Math.min(1, (now - startTime) / duration);
      // easeOutExpo
      const eased = t === 1 ? 1 : 1 - Math.pow(2, -10 * t);
      setShown(start + diff * eased);
      if (t < 1) {
        rafId = requestAnimationFrame(step);
      } else {
        setShown(value);
      }
    };

    rafId = requestAnimationFrame(step);
    return () => cancelAnimationFrame(rafId);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [value, prefersReduced]);

  return (
    <span className={`font-mono tabular-nums ${className || ""}`}>
      {shown.toFixed(decimals)}
    </span>
  );
}
