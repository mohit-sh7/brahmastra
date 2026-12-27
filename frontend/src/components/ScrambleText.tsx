import { useEffect, useState } from "react";
import { useReducedMotion } from "framer-motion";

const GLYPHS = "0123456789ABCDEFGHJKLMNPQRSTUVWXYZ#/_";

interface ScrambleTextProps {
  text: string;
  className?: string;
}

export function ScrambleText({ text, className }: ScrambleTextProps) {
  const prefersReduced = useReducedMotion();
  const [display, setDisplay] = useState(text);

  useEffect(() => {
    if (prefersReduced) {
      setDisplay(text);
      return;
    }

    let frame = 0;
    const totalFrames = 14;
    let rafId = 0;
    let lastTick = 0;

    const tick = (now: number) => {
      if (now - lastTick >= 28) {
        lastTick = now;
        frame++;
        const progress = frame / totalFrames;
        const resolvedLen = Math.floor(text.length * progress);

        let next = "";
        for (let i = 0; i < text.length; i++) {
          const ch = text[i];
          if (ch === " " || i < resolvedLen) {
            next += ch;
          } else {
            next += GLYPHS[(i * 7 + frame * 3) % GLYPHS.length];
          }
        }
        setDisplay(next);
      }

      if (frame < totalFrames) {
        rafId = requestAnimationFrame(tick);
      } else {
        setDisplay(text);
      }
    };

    rafId = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(rafId);
  }, [text, prefersReduced]);

  return <span className={className}>{display}</span>;
}
