import { useEffect, useRef } from "react";
import { motion, useReducedMotion } from "framer-motion";

export type SpaceFlightMode = "idle" | "drag" | "scanning" | "results";

interface Star {
  x: number;
  y: number;
  z: number;
  prevZ: number;
  size: number;
  isCyan: boolean;
  alpha: number;
}

interface Ripple {
  radius: number;
  maxRadius: number;
  alpha: number;
}

interface SpaceBackgroundProps {
  mode: SpaceFlightMode;
}

const STAR_COUNT = 340;
const DEPTH = 1100;

export function SpaceBackground({ mode }: SpaceBackgroundProps) {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const modeRef = useRef<SpaceFlightMode>(mode);
  const prefersReduced = useReducedMotion();

  useEffect(() => {
    modeRef.current = mode;
  }, [mode]);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext("2d");
    if (!ctx) return;

    let rafId = 0;
    let width = window.innerWidth;
    let height = window.innerHeight;
    let dpr = Math.min(window.devicePixelRatio || 1, 2);

    const resize = () => {
      width = window.innerWidth;
      height = window.innerHeight;
      dpr = Math.min(window.devicePixelRatio || 1, 2);
      canvas.width = Math.floor(width * dpr);
      canvas.height = Math.floor(height * dpr);
      canvas.style.width = `${width}px`;
      canvas.style.height = `${height}px`;
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    };
    resize();

    const makeStar = (randomZ = true): Star => ({
      x: (Math.random() - 0.5) * width * 2.2,
      y: (Math.random() - 0.5) * height * 2.2,
      z: randomZ ? Math.random() * DEPTH : DEPTH,
      prevZ: DEPTH,
      size: Math.random() * 1.35 + 0.35,
      isCyan: Math.random() < 0.16,
      alpha: Math.random() * 0.55 + 0.35,
    });

    const stars: Star[] = Array.from({ length: STAR_COUNT }, () => makeStar(true));
    const ripples: Ripple[] = [];
    let lastMode: SpaceFlightMode = modeRef.current;
    let rippleCooldown = 0;

    // Smooth cursor parallax state (spring inertia)
    const targetMouse = { x: width * 0.5, y: height * 0.45 };
    const mouse = { x: width * 0.5, y: height * 0.45 };
    let currentSpeed = modeRef.current === "scanning" ? 14 : 1.5;

    const handlePointerMove = (e: PointerEvent) => {
      targetMouse.x = e.clientX;
      targetMouse.y = e.clientY;
    };

    window.addEventListener("resize", resize);
    window.addEventListener("pointermove", handlePointerMove, { passive: true });

    const drawStatic = () => {
      ctx.fillStyle = "#06080C";
      ctx.fillRect(0, 0, width, height);

      // Subtle top-center deep space radial halo
      const halo = ctx.createRadialGradient(
        width * 0.5,
        height * 0.38,
        10,
        width * 0.5,
        height * 0.38,
        Math.max(width, height) * 0.72
      );
      halo.addColorStop(0, "rgba(56, 189, 248, 0.055)");
      halo.addColorStop(0.45, "rgba(15, 23, 42, 0.16)");
      halo.addColorStop(1, "rgba(6, 8, 12, 0)");
      ctx.fillStyle = halo;
      ctx.fillRect(0, 0, width, height);

      // Subtle dot matrix
      const gap = 36;
      ctx.fillStyle = "rgba(148, 163, 184, 0.065)";
      for (let gx = gap * 0.5; gx < width; gx += gap) {
        for (let gy = gap * 0.5; gy < height; gy += gap) {
          ctx.fillRect(gx, gy, 1, 1);
        }
      }

      // Static stars
      const cx = width * 0.5;
      const cy = height * 0.48;
      for (const s of stars) {
        const k = 320 / Math.max(s.z, 80);
        const px = cx + s.x * k;
        const py = cy + s.y * k;
        if (px < -10 || px > width + 10 || py < -10 || py > height + 10) continue;
        const opacity = Math.min(0.85, (1 - s.z / DEPTH) * s.alpha);
        ctx.fillStyle = s.isCyan
          ? `rgba(56, 189, 248, ${opacity.toFixed(3)})`
          : `rgba(226, 232, 240, ${opacity.toFixed(3)})`;
        ctx.beginPath();
        ctx.arc(px, py, Math.max(0.5, s.size * k * 0.45), 0, Math.PI * 2);
        ctx.fill();
      }
    };

    if (prefersReduced) {
      drawStatic();
      const onResizeReduced = () => {
        resize();
        drawStatic();
      };
      window.addEventListener("resize", onResizeReduced);
      return () => {
        window.removeEventListener("resize", resize);
        window.removeEventListener("resize", onResizeReduced);
        window.removeEventListener("pointermove", handlePointerMove);
      };
    }

    let lastTime = performance.now();

    const render = (now: number) => {
      const dt = Math.min(34, now - lastTime) / 16.666;
      lastTime = now;

      const activeMode = modeRef.current;

      // Trigger subtle radial ripple when entering drag mode
      if (activeMode === "drag" && rippleCooldown <= 0) {
        ripples.push({
          radius: 40,
          maxRadius: Math.max(width, height) * 0.6,
          alpha: 0.34,
        });
        rippleCooldown = 550;
      }
      if (activeMode !== lastMode && activeMode === "scanning") {
        ripples.push({
          radius: 28,
          maxRadius: Math.max(width, height) * 0.72,
          alpha: 0.42,
        });
      }
      lastMode = activeMode;
      rippleCooldown = Math.max(0, rippleCooldown - dt * 16.666);

      // Spring-damped cursor tracking
      const ease = 0.065 * dt;
      mouse.x += (targetMouse.x - mouse.x) * ease;
      mouse.y += (targetMouse.y - mouse.y) * ease;

      // Target flight velocity per mode
      const targetSpeed =
        activeMode === "scanning"
          ? 20.5
          : activeMode === "drag"
            ? 7.2
            : activeMode === "results"
              ? 1.05
              : 2.35;

      currentSpeed += (targetSpeed - currentSpeed) * 0.048 * dt;

      // Deep space clear with subtle motion trail blend at high warp
      const fadeAlpha =
        activeMode === "scanning" ? 0.58 : activeMode === "drag" ? 0.72 : 0.88;
      ctx.fillStyle = `rgba(6, 8, 12, ${fadeAlpha})`;
      ctx.fillRect(0, 0, width, height);

      // Parallax vanishing point follows cursor softly
      const offsetX = (mouse.x - width * 0.5) * 0.14;
      const offsetY = (mouse.y - height * 0.5) * 0.14;
      const cx = width * 0.5 - offsetX;
      const cy = height * 0.48 - offsetY;

      // Soft cosmic ice-cyan core glow around vanishing point
      const coreGlowAlpha =
        activeMode === "scanning" ? 0.11 : activeMode === "drag" ? 0.095 : 0.048;
      const halo = ctx.createRadialGradient(
        cx,
        cy,
        8,
        cx,
        cy,
        Math.max(width, height) * 0.58
      );
      halo.addColorStop(0, `rgba(56, 189, 248, ${coreGlowAlpha})`);
      halo.addColorStop(0.38, "rgba(14, 24, 38, 0.12)");
      halo.addColorStop(1, "rgba(6, 8, 12, 0)");
      ctx.fillStyle = halo;
      ctx.fillRect(0, 0, width, height);

      // Architectural dot-matrix grid with cursor radial spotlight
      const gap = 38;
      const spotR = activeMode === "drag" ? 310 : 230;
      const spotRSq = spotR * spotR;
      const gridAlphaBase = activeMode === "results" ? 0.04 : 0.062;
      const gridShiftX = (-(mouse.x - width * 0.5) * 0.025) % gap;
      const gridShiftY = (-(mouse.y - height * 0.5) * 0.025) % gap;

      for (let gx = gridShiftX; gx < width + gap; gx += gap) {
        for (let gy = gridShiftY; gy < height + gap; gy += gap) {
          const dx = gx - mouse.x;
          const dy = gy - mouse.y;
          const distSq = dx * dx + dy * dy;
          if (distSq < spotRSq) {
            const intensity = 1 - Math.sqrt(distSq) / spotR;
            ctx.fillStyle = `rgba(56, 189, 248, ${(
              gridAlphaBase +
              intensity * (activeMode === "drag" ? 0.34 : 0.22)
            ).toFixed(3)})`;
            const dotSize = 1 + intensity * 0.9;
            ctx.fillRect(gx - dotSize * 0.5, gy - dotSize * 0.5, dotSize, dotSize);
          } else {
            ctx.fillStyle = `rgba(148, 163, 184, ${gridAlphaBase})`;
            ctx.fillRect(gx, gy, 1, 1);
          }
        }
      }

      // Expanding radial ripples (drag-over / scan ignition)
      for (let i = ripples.length - 1; i >= 0; i--) {
        const r = ripples[i];
        r.radius += (activeMode === "scanning" ? 13 : 9.5) * dt;
        r.alpha *= Math.pow(0.955, dt);
        if (r.alpha < 0.01 || r.radius > r.maxRadius) {
          ripples.splice(i, 1);
          continue;
        }
        ctx.strokeStyle = `rgba(56, 189, 248, ${r.alpha.toFixed(3)})`;
        ctx.lineWidth = 1;
        ctx.beginPath();
        ctx.arc(width * 0.5, height * 0.5, r.radius, 0, Math.PI * 2);
        ctx.stroke();
      }

      // 3D Starfield Warp Projection
      const fov = Math.min(width, height) * 0.52;
      const streakFactor = Math.max(0, (currentSpeed - 1.1) * 0.42);

      for (let i = 0; i < stars.length; i++) {
        const s = stars[i];
        s.prevZ = s.z;
        s.z -= currentSpeed * dt;

        if (s.z <= 2) {
          s.x = (Math.random() - 0.5) * width * 2.25;
          s.y = (Math.random() - 0.5) * height * 2.25;
          s.z = DEPTH;
          s.prevZ = DEPTH;
          continue;
        }

        const k = fov / s.z;
        const px = cx + s.x * k;
        const py = cy + s.y * k;

        if (px < -80 || px > width + 80 || py < -80 || py > height + 80) {
          s.z = DEPTH;
          s.prevZ = DEPTH;
          continue;
        }

        const prevZTrail = s.z + currentSpeed * (1.25 + streakFactor * 0.72);
        const pk = fov / prevZTrail;
        const ox = cx + s.x * pk;
        const oy = cy + s.y * pk;

        const depthFade = 1 - s.z / DEPTH;
        const opacity = Math.min(0.95, depthFade * s.alpha * (activeMode === "results" ? 0.7 : 1.15));
        const radius = Math.max(0.45, s.size * (0.45 + depthFade * 1.15));

        const strokeRgb = s.isCyan ? "56, 189, 248" : "226, 232, 240";

        // Draw warp streak tail
        const dx = px - ox;
        const dy = py - oy;
        if (dx * dx + dy * dy > 1.2) {
          const grad = ctx.createLinearGradient(ox, oy, px, py);
          grad.addColorStop(0, `rgba(${strokeRgb}, 0)`);
          grad.addColorStop(1, `rgba(${strokeRgb}, ${(opacity * 0.92).toFixed(3)})`);
          ctx.strokeStyle = grad;
          ctx.lineWidth = Math.max(0.6, radius * 0.85);
          ctx.lineCap = "round";
          ctx.beginPath();
          ctx.moveTo(ox, oy);
          ctx.lineTo(px, py);
          ctx.stroke();
        }

        // Crisp star head
        ctx.fillStyle = `rgba(${strokeRgb}, ${opacity.toFixed(3)})`;
        ctx.beginPath();
        ctx.arc(px, py, radius * 0.75, 0, Math.PI * 2);
        ctx.fill();
      }

      rafId = requestAnimationFrame(render);
    };

    rafId = requestAnimationFrame(render);

    return () => {
      cancelAnimationFrame(rafId);
      window.removeEventListener("resize", resize);
      window.removeEventListener("pointermove", handlePointerMove);
    };
  }, [prefersReduced]);

  const beamDuration = mode === "scanning" ? 3.2 : mode === "drag" ? 5.5 : 13;

  return (
    <div className="pointer-events-none fixed inset-0 z-0 overflow-hidden bg-[#06080C]" aria-hidden="true">
      {/* Layer 1: 60fps Starfield Warp Canvas + Cursor Spotlight Dot Matrix */}
      <canvas ref={canvasRef} className="block h-full w-full" />

      {/* Layer 2: Precision Geometric SVG Light Beams */}
      <svg
        className="absolute inset-0 h-full w-full opacity-55"
        viewBox="0 0 1440 900"
        preserveAspectRatio="xMidYMid slice"
        fill="none"
      >
        <defs>
          <linearGradient id="beam-grad-a" x1="0%" y1="0%" x2="100%" y2="0%">
            <stop offset="0%" stopColor="#38BDF8" stopOpacity="0" />
            <stop offset="50%" stopColor="#38BDF8" stopOpacity="0.45" />
            <stop offset="100%" stopColor="#F4F7FA" stopOpacity="0" />
          </linearGradient>
          <linearGradient id="beam-grad-b" x1="0%" y1="0%" x2="0%" y2="100%">
            <stop offset="0%" stopColor="#38BDF8" stopOpacity="0" />
            <stop offset="50%" stopColor="#38BDF8" stopOpacity="0.28" />
            <stop offset="100%" stopColor="#38BDF8" stopOpacity="0" />
          </linearGradient>
        </defs>

        {/* Static faint architectural guide lines */}
        <path d="M 120 0 L 720 430 L 1320 0" stroke="rgba(255,255,255,0.035)" strokeWidth="1" />
        <path d="M 0 640 L 720 430 L 1440 640" stroke="rgba(255,255,255,0.025)" strokeWidth="1" />
        <path d="M 720 0 L 720 900" stroke="rgba(255,255,255,0.022)" strokeWidth="1" />

        {/* Animated travelling beams */}
        {!prefersReduced && (
          <>
            <motion.path
              d="M 120 0 L 720 430 L 1320 0"
              stroke="url(#beam-grad-a)"
              strokeWidth="1.25"
              strokeDasharray="160 1200"
              animate={{ strokeDashoffset: [1360, 0] }}
              transition={{ duration: beamDuration, repeat: Infinity, ease: "linear" }}
            />
            <motion.path
              d="M 0 640 L 720 430 L 1440 640"
              stroke="url(#beam-grad-a)"
              strokeWidth="1.1"
              strokeDasharray="130 1450"
              animate={{ strokeDashoffset: [0, 1580] }}
              transition={{
                duration: beamDuration * 1.18,
                repeat: Infinity,
                ease: "linear",
                delay: 1.4,
              }}
            />
            <motion.path
              d="M 720 0 L 720 900"
              stroke="url(#beam-grad-b)"
              strokeWidth="1"
              strokeDasharray="110 900"
              animate={{ strokeDashoffset: [1010, 0] }}
              transition={{
                duration: beamDuration * 0.9,
                repeat: Infinity,
                ease: "linear",
                delay: 0.6,
              }}
            />
          </>
        )}
      </svg>

      {/* Layer 3: Film grain overlay (2.5% opacity) + top-down vignette */}
      <div className="film-grain absolute inset-0 opacity-[0.028]" />
      <div
        className="absolute inset-0"
        style={{
          background:
            "radial-gradient(ellipse 85% 65% at 50% 42%, transparent 0%, rgba(6,8,12,0.52) 68%, rgba(6,8,12,0.92) 100%)",
        }}
      />
      <div
        className="absolute inset-x-0 top-0 h-44"
        style={{
          background:
            "linear-gradient(to bottom, rgba(6,8,12,0.88) 0%, rgba(6,8,12,0.28) 55%, transparent 100%)",
        }}
      />
    </div>
  );
}
