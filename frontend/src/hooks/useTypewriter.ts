import { useEffect, useState } from "react";
import { useReducedMotion } from "framer-motion";

/** Lightweight typewriter reveal hook for the live terminal feed */
export function useTypewriter(text: string, speedMs = 14): string {
  const prefersReduced = useReducedMotion();
  const [output, setOutput] = useState(prefersReduced ? text : "");

  useEffect(() => {
    if (prefersReduced) {
      setOutput(text);
      return;
    }

    setOutput("");
    if (!text) return;

    let idx = 0;
    const timer = window.setInterval(() => {
      idx += 2; // Crisp fast technical cadence
      if (idx >= text.length) {
        setOutput(text);
        window.clearInterval(timer);
      } else {
        setOutput(text.slice(0, idx));
      }
    }, speedMs);

    return () => window.clearInterval(timer);
  }, [text, speedMs, prefersReduced]);

  return output;
}
