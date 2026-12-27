import { useEffect, useRef, useState } from "react";
import { motion, useMotionValue, useSpring, useReducedMotion } from "framer-motion";
import { ArrowRight } from "lucide-react";
import { cn } from "@/src/lib/utils";

interface StarShip {
  x: number;
  y: number;
  vx: number;
  vy: number;
  angle: number;
  team: "rebel" | "empire";
  speed: number;
  phase: number;
  bank: number;
  fireCooldown: number;
  heavyCooldown: number;
  hitFlash: number;
  trail: { x: number; y: number }[];
}

interface LaserBolt {
  x: number;
  y: number;
  vx: number;
  vy: number;
  angle: number;
  life: number;
  maxLife: number;
  team: "rebel" | "empire";
  heavy: boolean;
}

interface ComicPop {
  x: number;
  y: number;
  r: number;
  maxR: number;
  life: number;
  maxLife: number;
  rot: number;
  color: string;
  core: string;
}

interface Spark {
  x: number;
  y: number;
  vx: number;
  vy: number;
  life: number;
  maxLife: number;
  size: number;
  color: string;
}

interface FrostCrystal {
  x: number;
  y: number;
  angle: number;
  length: number;
  depth: number;
  seed: number;
}

interface StarshipButtonProps {
  onClick: () => void;
  ready: boolean;
  /** True when console allows idle animations (e.g. not dragging files) */
  activeIdle?: boolean;
  label?: string;
  className?: string;
  /** Inactivity delay before frost creeps inward (defaults to 2000ms) */
  idleDelayMs?: number;
}

/** Draws a recursive crystalline fern/snowflake branch growing inward from button corners */
function drawFrostFern(
  ctx: CanvasRenderingContext2D,
  x: number,
  y: number,
  angle: number,
  length: number,
  depth: number,
  growth: number,
  alpha: number,
  seed: number
) {
  if (depth <= 0 || length < 2 || growth <= 0.02) return;
  const segLen = length * Math.min(1, growth);
  const ex = x + Math.cos(angle) * segLen;
  const ey = y + Math.sin(angle) * segLen;

  ctx.save();
  ctx.strokeStyle = `rgba(235, 248, 255, ${(alpha * (0.5 + depth * 0.14)).toFixed(3)})`;
  ctx.lineWidth = Math.max(0.55, depth * 0.38);
  ctx.lineCap = "round";
  ctx.beginPath();
  ctx.moveTo(x, y);
  ctx.lineTo(ex, ey);
  ctx.stroke();

  if (growth > 0.28) {
    const subGrowth = Math.min(1, (growth - 0.28) / 0.72);
    const branchPairs = depth >= 3 ? 2 : 1;
    for (let i = 1; i <= branchPairs; i++) {
      const t = i / (branchPairs + 0.4);
      const bx = x + Math.cos(angle) * segLen * t;
      const by = y + Math.sin(angle) * segLen * t;
      const spread = 0.56 + Math.sin(seed + i * 2.1) * 0.14;
      const childLen = length * (0.48 - i * 0.06);
      drawFrostFern(ctx, bx, by, angle - spread, childLen, depth - 1, subGrowth, alpha * 0.88, seed + i * 1.7);
      drawFrostFern(ctx, bx, by, angle + spread, childLen, depth - 1, subGrowth, alpha * 0.88, seed + i * 3.1);
    }
  }
  ctx.restore();
}

/** Draws delicate hairline ice cracks radiating inward from the button rim */
function drawIceCrack(
  ctx: CanvasRenderingContext2D,
  points: { x: number; y: number }[],
  progress: number,
  alpha: number,
  width = 0.85
) {
  if (points.length < 2 || progress <= 0.02) return;
  const totalSegs = points.length - 1;
  const scaled = Math.min(totalSegs, progress * totalSegs);
  const fullSegs = Math.floor(scaled);
  const frac = scaled - fullSegs;

  ctx.save();
  ctx.lineCap = "round";
  ctx.lineJoin = "round";
  ctx.strokeStyle = `rgba(224, 242, 254, ${alpha.toFixed(3)})`;
  ctx.lineWidth = width;
  ctx.beginPath();
  ctx.moveTo(points[0].x, points[0].y);
  for (let i = 1; i <= fullSegs; i++) {
    ctx.lineTo(points[i].x, points[i].y);
  }
  if (fullSegs < totalSegs && frac > 0) {
    const p0 = points[fullSegs];
    const p1 = points[fullSegs + 1];
    ctx.lineTo(p0.x + (p1.x - p0.x) * frac, p0.y + (p1.y - p0.y) * frac);
  }
  ctx.stroke();
  ctx.restore();
}

/** Cute chunky cartoon X-Wing fighter */
function drawXWing(ctx: CanvasRenderingContext2D, s: StarShip) {
  const squash = 1 - Math.abs(Math.sin(s.bank)) * 0.22;

  // Soft thruster exhaust trail
  if (s.trail.length > 1) {
    ctx.save();
    ctx.beginPath();
    ctx.moveTo(s.trail[0].x, s.trail[0].y);
    for (let i = 1; i < s.trail.length; i++) ctx.lineTo(s.trail[i].x, s.trail[i].y);
    ctx.strokeStyle = "rgba(255, 166, 94, 0.55)";
    ctx.lineWidth = 2.4;
    ctx.lineCap = "round";
    ctx.stroke();
    ctx.restore();
  }

  ctx.save();
  ctx.translate(s.x, s.y);
  ctx.rotate(s.angle);
  ctx.scale(1, squash);

  // Glowing pink-orange engines
  ctx.fillStyle = "#FF8B5A";
  ctx.beginPath();
  ctx.arc(-6.4, -3.2, 1.9, 0, Math.PI * 2);
  ctx.arc(-6.4, 3.2, 1.9, 0, Math.PI * 2);
  ctx.fill();
  ctx.fillStyle = "#FFF7ED";
  ctx.beginPath();
  ctx.arc(-6.6, -3.2, 0.9, 0, Math.PI * 2);
  ctx.arc(-6.6, 3.2, 0.9, 0, Math.PI * 2);
  ctx.fill();

  // Chunky cartoon wings (S-foils)
  ctx.lineJoin = "round";
  ctx.lineCap = "round";
  ctx.fillStyle = "#F1F5F9";
  ctx.strokeStyle = "#0F172A";
  ctx.lineWidth = 1.25;

  // Top & bottom swept wings
  ctx.beginPath();
  ctx.moveTo(0.5, -2.2);
  ctx.lineTo(-4.8, -8.8);
  ctx.lineTo(-6.2, -8.0);
  ctx.lineTo(-4.8, -2.2);
  ctx.closePath();
  ctx.fill();
  ctx.stroke();

  ctx.beginPath();
  ctx.moveTo(0.5, 2.2);
  ctx.lineTo(-4.8, 8.8);
  ctx.lineTo(-6.2, 8.0);
  ctx.lineTo(-4.8, 2.2);
  ctx.closePath();
  ctx.fill();
  ctx.stroke();

  // Iconic Rebel red wing stripes
  ctx.fillStyle = "#EF4444";
  ctx.fillRect(-5.0, -7.2, 2.2, 1.8);
  ctx.fillRect(-5.0, 5.4, 2.2, 1.8);

  // Wingtip laser cannons
  ctx.strokeStyle = "#334155";
  ctx.lineWidth = 1.3;
  ctx.beginPath();
  ctx.moveTo(-4.2, -8.3);
  ctx.lineTo(3.2, -8.3);
  ctx.moveTo(-4.2, 8.3);
  ctx.lineTo(3.2, 8.3);
  ctx.stroke();

  // Rounded nose fuselage
  ctx.fillStyle = "#FFFFFF";
  ctx.strokeStyle = "#0F172A";
  ctx.lineWidth = 1.25;
  ctx.beginPath();
  ctx.moveTo(9.8, 0);
  ctx.quadraticCurveTo(6.0, -3.1, -6.2, -3.1);
  ctx.lineTo(-6.2, 3.1);
  ctx.quadraticCurveTo(6.0, 3.1, 9.8, 0);
  ctx.closePath();
  ctx.fill();
  ctx.stroke();

  // Red nose band
  ctx.fillStyle = "#EF4444";
  ctx.beginPath();
  ctx.moveTo(4.2, -2.0);
  ctx.lineTo(6.4, -1.4);
  ctx.lineTo(6.4, 1.4);
  ctx.lineTo(4.2, 2.0);
  ctx.closePath();
  ctx.fill();

  // Cute canopy & tiny blue astromech droid dot (R2!)
  ctx.fillStyle = "#38BDF8";
  ctx.strokeStyle = "#0F172A";
  ctx.lineWidth = 0.8;
  ctx.beginPath();
  ctx.ellipse(0.4, 0, 2.4, 1.4, 0, 0, Math.PI * 2);
  ctx.fill();
  ctx.stroke();

  ctx.fillStyle = "#0284C7";
  ctx.beginPath();
  ctx.arc(-3.2, 0, 1.2, 0, Math.PI * 2);
  ctx.fill();

  // Cartoon shield pop on hit
  if (s.hitFlash > 0) {
    ctx.strokeStyle = `rgba(254, 215, 170, ${s.hitFlash.toFixed(2)})`;
    ctx.fillStyle = `rgba(239, 68, 68, ${(s.hitFlash * 0.24).toFixed(2)})`;
    ctx.lineWidth = 1.8;
    ctx.beginPath();
    ctx.arc(0, 0, 11.5, 0, Math.PI * 2);
    ctx.fill();
    ctx.stroke();
  }

  ctx.restore();
}

/** Cute chunky cartoon TIE Fighter */
function drawTieFighter(ctx: CanvasRenderingContext2D, s: StarShip) {
  const squash = 1 - Math.abs(Math.sin(s.bank)) * 0.16;

  // Faint emerald ion trail
  if (s.trail.length > 1) {
    ctx.save();
    ctx.beginPath();
    ctx.moveTo(s.trail[0].x, s.trail[0].y);
    for (let i = 1; i < s.trail.length; i++) ctx.lineTo(s.trail[i].x, s.trail[i].y);
    ctx.strokeStyle = "rgba(74, 222, 128, 0.35)";
    ctx.lineWidth = 1.8;
    ctx.lineCap = "round";
    ctx.stroke();
    ctx.restore();
  }

  ctx.save();
  ctx.translate(s.x, s.y);
  ctx.rotate(s.angle);
  ctx.scale(1, squash);

  // Connecting wing struts
  ctx.fillStyle = "#94A3B8";
  ctx.strokeStyle = "#0F172A";
  ctx.lineWidth = 1.1;
  ctx.fillRect(-1.6, -7.8, 3.2, 15.6);
  ctx.strokeRect(-1.6, -7.8, 3.2, 15.6);

  // Thick chunky twin solar panels
  ctx.fillStyle = "#1E293B";
  ctx.strokeStyle = "#CBD5E1";
  ctx.lineWidth = 1.25;
  ctx.beginPath();
  ctx.roundRect(-6.8, -9.8, 13.6, 3.0, 1.4);
  ctx.fill();
  ctx.stroke();

  ctx.beginPath();
  ctx.roundRect(-6.8, 6.8, 13.6, 3.0, 1.4);
  ctx.fill();
  ctx.stroke();

  // Dark outline around solar wings for pop
  ctx.strokeStyle = "#0F172A";
  ctx.lineWidth = 0.7;
  ctx.strokeRect(-6.8, -9.8, 13.6, 3.0);
  ctx.strokeRect(-6.8, 6.8, 13.6, 3.0);

  // Cute round ball cockpit
  ctx.fillStyle = "#CBD5E1";
  ctx.strokeStyle = "#0F172A";
  ctx.lineWidth = 1.3;
  ctx.beginPath();
  ctx.arc(0, 0, 4.4, 0, Math.PI * 2);
  ctx.fill();
  ctx.stroke();

  // Iconic dark octagonal/circle cockpit window facing forward
  ctx.fillStyle = "#0F172A";
  ctx.beginPath();
  ctx.arc(2.0, 0, 1.9, 0, Math.PI * 2);
  ctx.fill();

  // Little cartoon eye glint on cockpit glass
  ctx.fillStyle = "#4ADE80";
  ctx.beginPath();
  ctx.arc(2.5, -0.6, 0.7, 0, Math.PI * 2);
  ctx.fill();

  // Hit flash bubble
  if (s.hitFlash > 0) {
    ctx.strokeStyle = `rgba(187, 247, 208, ${s.hitFlash.toFixed(2)})`;
    ctx.fillStyle = `rgba(34, 197, 94, ${(s.hitFlash * 0.25).toFixed(2)})`;
    ctx.lineWidth = 1.8;
    ctx.beginPath();
    ctx.arc(0, 0, 11.2, 0, Math.PI * 2);
    ctx.fill();
    ctx.stroke();
  }

  ctx.restore();
}

/** Draw a comic starburst impact flash */
function drawComicPop(ctx: CanvasRenderingContext2D, pop: ComicPop, alpha: number) {
  const spikes = 7;
  const t = 1 - pop.life / pop.maxLife;
  const outer = pop.r * (0.65 + t * 0.85);
  const inner = outer * 0.44;

  ctx.save();
  ctx.globalAlpha = alpha * (pop.life / pop.maxLife);
  ctx.translate(pop.x, pop.y);
  ctx.rotate(pop.rot + t * 0.5);

  ctx.fillStyle = pop.color;
  ctx.strokeStyle = "#0F172A";
  ctx.lineWidth = 0.8;
  ctx.beginPath();
  for (let i = 0; i < spikes * 2; i++) {
    const rad = i % 2 === 0 ? outer : inner;
    const a = (i / (spikes * 2)) * Math.PI * 2;
    const px = Math.cos(a) * rad;
    const py = Math.sin(a) * rad;
    if (i === 0) ctx.moveTo(px, py);
    else ctx.lineTo(px, py);
  }
  ctx.closePath();
  ctx.fill();
  ctx.stroke();

  ctx.fillStyle = pop.core;
  ctx.beginPath();
  ctx.arc(0, 0, inner * 0.72, 0, Math.PI * 2);
  ctx.fill();
  ctx.restore();
}

/** Helper: compute corner radii for the unified organic freeze/thaw front */
function getCornerFronts(width: number, height: number, progress: number) {
  const diag = Math.hypot(width * 0.54, height * 0.62);
  const maxR = diag * 1.18;
  // Smooth soft mist feather while moving; locks completely sharp & solid at 0 and 1
  const feather = Math.sin(Math.min(1, Math.max(0, progress)) * Math.PI) * 34;

  // Slight organic lead offsets so corners creep in together naturally (top-right leads gently)
  const corners = [
    { x: 0, y: 0, lead: 1.03 }, // top-left
    { x: width, y: 0, lead: 1.12 }, // top-right
    { x: 0, y: height, lead: 0.98 }, // bottom-left
    { x: width, y: height, lead: 1.06 }, // bottom-right
  ];

  // Rim side-pill boost so edges frost slightly ahead of the exact center
  const rimAlpha = Math.max(0, Math.min(1, (progress - 0.14) / 0.55));
  const rimThickness = Math.pow(progress, 0.9) * (height * 0.62);

  return {
    diag,
    maxR,
    feather,
    rimAlpha,
    rimThickness,
    corners: corners.map((c) => {
      const r = Math.max(0, progress * (maxR + 18) * c.lead);
      const inner = Math.max(0, r - feather);
      return { x: c.x, y: c.y, r, inner };
    }),
  };
}

/** Paint the organic corner-to-center alpha mask onto an offscreen canvas */
function paintFrostMask(
  mctx: CanvasRenderingContext2D,
  width: number,
  height: number,
  progress: number,
  radiusExpand = 0
) {
  mctx.clearRect(0, 0, width, height);
  if (progress <= 0.002 && radiusExpand <= 0) return;

  const { corners, feather, rimAlpha, rimThickness } = getCornerFronts(width, height, progress);

  mctx.save();
  for (const c of corners) {
    const outer = Math.max(0.5, c.r + radiusExpand);
    const inner = Math.max(0, Math.min(outer - 0.5, c.inner + radiusExpand * 0.85));
    const grad = mctx.createRadialGradient(c.x, c.y, inner, c.x, c.y, outer);
    grad.addColorStop(0, "rgba(0, 0, 0, 1)");
    grad.addColorStop(0.58, "rgba(0, 0, 0, 0.72)");
    grad.addColorStop(1, "rgba(0, 0, 0, 0)");
    mctx.fillStyle = grad;
    mctx.beginPath();
    mctx.arc(c.x, c.y, outer, 0, Math.PI * 2);
    mctx.fill();
  }

  // Gentle inward creep along the long top & bottom pill edges so frost hugs the frame before closing the center
  if (rimAlpha > 0.01) {
    const spread = rimThickness + radiusExpand * 0.45 + feather * 0.35;
    const topG = mctx.createLinearGradient(0, 0, 0, spread);
    topG.addColorStop(0, `rgba(0, 0, 0, ${Math.min(1, rimAlpha * 1.1).toFixed(3)})`);
    topG.addColorStop(0.6, `rgba(0, 0, 0, ${(rimAlpha * 0.55).toFixed(3)})`);
    topG.addColorStop(1, "rgba(0, 0, 0, 0)");
    mctx.fillStyle = topG;
    mctx.fillRect(0, 0, width, Math.min(height, spread));

    const botG = mctx.createLinearGradient(0, height, 0, height - spread);
    botG.addColorStop(0, `rgba(0, 0, 0, ${Math.min(1, rimAlpha * 1.1).toFixed(3)})`);
    botG.addColorStop(0.6, `rgba(0, 0, 0, ${(rimAlpha * 0.55).toFixed(3)})`);
    botG.addColorStop(1, "rgba(0, 0, 0, 0)");
    mctx.fillStyle = botG;
    mctx.fillRect(0, Math.max(0, height - spread), width, Math.min(height, spread));
  }

  // Guarantee absolute 100% solid edge-to-edge fill once progress approaches 1
  if (progress > 0.86) {
    const lock = Math.min(1, (progress - 0.86) / 0.14);
    mctx.fillStyle = `rgba(0, 0, 0, ${lock.toFixed(3)})`;
    mctx.fillRect(0, 0, width, height);
  }
  mctx.restore();
}

/** Local frost coverage (0..1) at a point so bubbles/cracks crystallize as the front passes */
function localFrostAt(x: number, y: number, width: number, height: number, progress: number) {
  if (progress <= 0.01) return 0;
  if (progress >= 0.96) return 1;
  const { corners, feather } = getCornerFronts(width, height, progress);
  let best = 0;
  for (const c of corners) {
    const d = Math.hypot(x - c.x, y - c.y);
    const span = Math.max(12, feather);
    const cov = Math.max(0, Math.min(1, (c.r - d) / span));
    if (cov > best) best = cov;
  }
  return best;
}

/** Build matching CSS mask-image so the blurred frosted glass backdrop moves pixel-for-pixel with the canvas */
function buildCornerMaskCss(width: number, height: number, progress: number) {
  if (progress <= 0.002) return "linear-gradient(transparent, transparent)";
  if (progress >= 0.98) return "none";
  const { corners, rimAlpha, rimThickness, feather } = getCornerFronts(width, height, progress);

  const layers = corners
    .filter((c) => c.r >= 0.5)
    .map((c) => {
      const outer = c.r.toFixed(1);
      const inner = Math.min(c.r - 0.1, c.inner).toFixed(1);
      return `radial-gradient(circle ${outer}px at ${c.x}px ${c.y}px, rgba(0,0,0,1) ${inner}px, rgba(0,0,0,0) ${outer}px)`;
    });

  if (rimAlpha > 0.01) {
    const spread = Math.min(height, rimThickness + feather * 0.35).toFixed(1);
    layers.push(
      `linear-gradient(to bottom, rgba(0,0,0,${Math.min(1, rimAlpha).toFixed(2)}) 0px, rgba(0,0,0,0) ${spread}px)`
    );
    layers.push(
      `linear-gradient(to top, rgba(0,0,0,${Math.min(1, rimAlpha).toFixed(2)}) 0px, rgba(0,0,0,0) ${spread}px)`
    );
  }

  return layers.length > 0 ? layers.join(", ") : "linear-gradient(transparent, transparent)";
}

/** Smooth cubic ease-in-out for organic unhurried icing & thawing */
function easeInOutCubic(t: number) {
  return t < 0.5 ? 4 * t * t * t : 1 - Math.pow(-2 * t + 2, 3) / 2;
}

export function StarshipButton({
  onClick,
  ready,
  activeIdle = true,
  label = "Initialize Scan",
  className,
  idleDelayMs = 2000,
}: StarshipButtonProps) {
  const prefersReduced = useReducedMotion();
  const [engaged, setEngaged] = useState(false);
  const [idleReached, setIdleReached] = useState(false);
  const [visualFrost, setVisualFrost] = useState(0);
  const [btnSize, setBtnSize] = useState({ width: 248, height: 54 });

  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const frostProgressRef = useRef(0);
  const targetFrostRef = useRef(0);
  const rafRef = useRef<number | null>(null);
  const lastFrameRef = useRef(0);
  const lastUiSyncRef = useRef(0);

  const btnX = useMotionValue(0);
  const btnY = useMotionValue(0);
  const springX = useSpring(btnX, { stiffness: 340, damping: 26 });
  const springY = useSpring(btnY, { stiffness: 340, damping: 26 });

  const shouldFreeze = !prefersReduced && activeIdle && idleReached && !engaged;

  // Global 2-second inactivity detector
  useEffect(() => {
    if (prefersReduced) {
      setIdleReached(false);
      return;
    }

    let timer: number | null = null;
    const scheduleIdle = () => {
      if (timer !== null) window.clearTimeout(timer);
      timer = window.setTimeout(() => {
        setIdleReached(true);
      }, idleDelayMs);
    };

    const handleActivity = () => {
      setIdleReached(false);
      scheduleIdle();
    };

    scheduleIdle();
    const events: (keyof WindowEventMap)[] = [
      "pointermove",
      "pointerdown",
      "keydown",
      "wheel",
      "touchstart",
    ];
    events.forEach((ev) => window.addEventListener(ev, handleActivity, { passive: true }));

    return () => {
      if (timer !== null) window.clearTimeout(timer);
      events.forEach((ev) => window.removeEventListener(ev, handleActivity));
    };
  }, [idleDelayMs, prefersReduced]);

  useEffect(() => {
    targetFrostRef.current = shouldFreeze ? 1 : 0;

    if (prefersReduced) {
      frostProgressRef.current = 0;
      setVisualFrost(0);
      return;
    }

    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext("2d");
    if (!ctx) return;

    if (rafRef.current !== null) return;

    // Offscreen scratch canvases for corner-to-center frost masking & shimmering front edge
    const frostCanvas = document.createElement("canvas");
    const fctx = frostCanvas.getContext("2d");
    const edgeCanvas = document.createElement("canvas");
    const ectx = edgeCanvas.getContext("2d");
    if (!fctx || !ectx) return;

    let width = 248;
    let height = 54;
    const dpr = Math.min(window.devicePixelRatio || 1, 2);

    const syncSize = () => {
      const rect = canvas.getBoundingClientRect();
      width = Math.max(180, Math.round(rect.width) || 248);
      height = Math.max(46, Math.round(rect.height) || 54);
      const pw = Math.floor(width * dpr);
      const ph = Math.floor(height * dpr);

      canvas.width = pw;
      canvas.height = ph;
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);

      frostCanvas.width = pw;
      frostCanvas.height = ph;
      fctx.setTransform(dpr, 0, 0, dpr, 0, 0);

      edgeCanvas.width = pw;
      edgeCanvas.height = ph;
      ectx.setTransform(dpr, 0, 0, dpr, 0, 0);

      setBtnSize((prev) =>
        Math.abs(prev.width - width) > 1 || Math.abs(prev.height - height) > 1
          ? { width, height }
          : prev
      );
    };
    syncSize();

    const ro = new ResizeObserver(syncSize);
    ro.observe(canvas);

    // Delicate snowflake ferns anchored primarily at top-right plus subtle left/bottom corners
    const makeCrystals = (): FrostCrystal[] => [
      { x: width - 2, y: 8, angle: Math.PI * 0.84, length: 34, depth: 3, seed: 1.2 },
      { x: width - 16, y: 0, angle: Math.PI * 0.56, length: 22, depth: 3, seed: 2.8 },
      { x: width - 2, y: 20, angle: Math.PI * 1.06, length: 18, depth: 2, seed: 4.1 },
      { x: 4, y: 4, angle: Math.PI * 0.22, length: 20, depth: 2, seed: 3.4 },
      { x: 3, y: height - 4, angle: -Math.PI * 0.2, length: 18, depth: 2, seed: 0.9 },
      { x: width - 4, y: height - 5, angle: -Math.PI * 0.82, length: 16, depth: 2, seed: 5.1 },
    ];
    let crystals = makeCrystals();
    let prevW = width;

    // Hairline glass cracks fracturing inward from the edges
    const makeCracks = () => [
      {
        alpha: 0.62,
        width: 0.9,
        points: [
          { x: width * 0.91, y: 0 },
          { x: width * 0.84, y: height * 0.22 },
          { x: width * 0.77, y: height * 0.44 },
          { x: width * 0.7, y: height * 0.52 },
        ],
      },
      {
        alpha: 0.55,
        width: 0.85,
        points: [
          { x: 0, y: height * 0.52 },
          { x: width * 0.1, y: height * 0.6 },
          { x: width * 0.2, y: height * 0.66 },
        ],
      },
      {
        alpha: 0.5,
        width: 0.85,
        points: [
          { x: width * 0.4, y: height },
          { x: width * 0.37, y: height * 0.7 },
          { x: width * 0.34, y: height * 0.54 },
        ],
      },
      {
        alpha: 0.38,
        width: 0.7,
        points: [
          { x: width, y: height * 0.68 },
          { x: width * 0.86, y: height * 0.78 },
          { x: width * 0.68, y: height * 0.9 },
        ],
      },
      {
        alpha: 0.28,
        width: 0.65,
        points: [
          { x: width, y: height * 0.76 },
          { x: width * 0.83, y: height * 0.86 },
          { x: width * 0.64, y: height * 0.96 },
        ],
      },
    ];
    let cracks = makeCracks();

    // Cluster of tiny hollow frozen air bubbles trapped beneath the glass (upper right-center)
    const makeBubbles = () => [
      { x: width * 0.56, y: height * 0.24, r: 1.5, alpha: 0.58 },
      { x: width * 0.59, y: height * 0.3, r: 1.0, alpha: 0.5 },
      { x: width * 0.62, y: height * 0.2, r: 2.1, alpha: 0.55 },
      { x: width * 0.64, y: height * 0.28, r: 1.3, alpha: 0.65 },
      { x: width * 0.67, y: height * 0.22, r: 1.8, alpha: 0.48 },
      { x: width * 0.7, y: height * 0.34, r: 1.1, alpha: 0.45 },
      { x: width * 0.61, y: height * 0.42, r: 1.2, alpha: 0.4 },
      { x: width * 0.14, y: height * 0.26, r: 1.3, alpha: 0.38 },
      { x: width * 0.75, y: height * 0.26, r: 1.0, alpha: 0.38 },
    ];
    let bubbles = makeBubbles();

    // Fine drifting frost specks
    const specks = Array.from({ length: 20 }, () => ({
      x: Math.random() * width,
      y: Math.random() * height,
      vx: (Math.random() - 0.5) * 0.12,
      vy: -0.04 - Math.random() * 0.08,
      size: 0.55 + Math.random() * 0.9,
      alpha: 0.24 + Math.random() * 0.42,
    }));

    // Playful Star Wars cartoon dogfighters: 1 chunky X-Wing vs 1 chunky TIE Fighter
    const ships: StarShip[] = [
      {
        x: width * 0.22,
        y: height * 0.46,
        vx: 0.85,
        vy: 0.1,
        angle: 0,
        team: "rebel",
        speed: 0.85,
        phase: 0.4,
        bank: 0,
        fireCooldown: 16,
        heavyCooldown: 68,
        hitFlash: 0,
        trail: [],
      },
      {
        x: width * 0.78,
        y: height * 0.54,
        vx: -0.82,
        vy: -0.1,
        angle: Math.PI,
        team: "empire",
        speed: 0.82,
        phase: 2.2,
        bank: 0,
        fireCooldown: 22,
        heavyCooldown: 80,
        hitFlash: 0,
        trail: [],
      },
    ];

    const bolts: LaserBolt[] = [];
    const pops: ComicPop[] = [];
    const sparks: Spark[] = [];

    const spawnPop = (x: number, y: number, team: "rebel" | "empire", big: boolean) => {
      const color = team === "rebel" ? "#EF4444" : "#22C55E";
      const core = team === "rebel" ? "#FEF08A" : "#DCFCE7";
      pops.push({
        x,
        y,
        r: big ? 8.5 : 5.5,
        maxR: big ? 12 : 8,
        life: big ? 16 : 11,
        maxLife: big ? 16 : 11,
        rot: Math.random() * Math.PI,
        color,
        core,
      });
      const count = big ? 7 : 4;
      for (let i = 0; i < count; i++) {
        const a = Math.random() * Math.PI * 2;
        const spd = 0.7 + Math.random() * (big ? 1.8 : 1.1);
        sparks.push({
          x,
          y,
          vx: Math.cos(a) * spd,
          vy: Math.sin(a) * spd,
          life: 14 + Math.random() * 8,
          maxLife: 22,
          size: big ? 2.1 : 1.5,
          color: i % 2 === 0 ? "#FFFFFF" : color,
        });
      }
    };

    lastFrameRef.current = performance.now();

    const tick = (now: number) => {
      const dtMs = Math.min(40, Math.max(1, now - lastFrameRef.current));
      const dt = dtMs / 16.666;
      lastFrameRef.current = now;

      if (Math.abs(width - prevW) > 2) {
        crystals = makeCrystals();
        cracks = makeCracks();
        bubbles = makeBubbles();
        prevW = width;
      }

      // Unhurried organic icing from corners to center (~2.2s) and matching melt from center back to corners (~1.8s)
      const target = targetFrostRef.current;
      const cur = frostProgressRef.current;
      if (target > cur) {
        frostProgressRef.current = Math.min(1, cur + dtMs / 2200);
      } else if (target < cur) {
        frostProgressRef.current = Math.max(0, cur - dtMs / 1800);
      }

      const raw = frostProgressRef.current;
      const eased = easeInOutCubic(raw);

      // Sync smooth 60fps progress while transitioning so CSS corner mask tracks the canvas pixel-for-pixel
      if (target !== cur || now - lastUiSyncRef.current > 32 || raw === 0 || raw === 1) {
        lastUiSyncRef.current = now;
        setVisualFrost(eased);
      }

      ctx.clearRect(0, 0, width, height);

      if (raw <= 0.002 && target === 0) {
        ro.disconnect();
        rafRef.current = null;
        return;
      }

      // --- Draw FULL frost pane details into offscreen frostCanvas ---
      fctx.clearRect(0, 0, width, height);

      // 1. Subtle diagonal icy crystal facet sheen across the full sheet
      fctx.save();
      const facetA = fctx.createLinearGradient(0, 0, width, height);
      facetA.addColorStop(0, "rgba(186, 230, 253, 0.08)");
      facetA.addColorStop(0.42, "rgba(224, 242, 254, 0.14)");
      facetA.addColorStop(0.48, "rgba(12, 34, 54, 0.05)");
      facetA.addColorStop(1, "rgba(125, 211, 252, 0.16)");
      fctx.fillStyle = facetA;
      fctx.fillRect(0, 0, width, height);

      fctx.beginPath();
      fctx.moveTo(width * 0.44, 0);
      fctx.lineTo(width * 0.68, 0);
      fctx.lineTo(width * 0.48, height);
      fctx.lineTo(width * 0.28, height);
      fctx.closePath();
      fctx.fillStyle = "rgba(224, 242, 254, 0.065)";
      fctx.fill();
      fctx.restore();

      // 2. Full-edge soft misty blue-white frosted vignette rim
      fctx.save();
      const rimGrad = fctx.createRadialGradient(
        width * 0.5,
        height * 0.5,
        Math.min(width, height) * 0.12,
        width * 0.5,
        height * 0.5,
        width * 0.58
      );
      rimGrad.addColorStop(0, "rgba(30, 62, 86, 0.14)");
      rimGrad.addColorStop(0.55, "rgba(56, 118, 158, 0.25)");
      rimGrad.addColorStop(0.84, "rgba(104, 184, 224, 0.42)");
      rimGrad.addColorStop(1, "rgba(186, 230, 253, 0.66)");
      fctx.fillStyle = rimGrad;
      fctx.fillRect(0, 0, width, height);

      // Soft luminous outer pill perimeter glow
      fctx.strokeStyle = "rgba(186, 230, 253, 0.72)";
      fctx.lineWidth = 4.5;
      fctx.shadowColor = "rgba(125, 211, 252, 0.9)";
      fctx.shadowBlur = 12;
      fctx.beginPath();
      fctx.roundRect(1, 1, width - 2, height - 2, height * 0.5);
      fctx.stroke();
      fctx.restore();

      // 3. Delicate hairline ice cracks spreading inward from corners/rim as front moves
      const crackProgress = Math.max(0, Math.min(1, (eased - 0.06) / 0.88));
      for (const cr of cracks) {
        drawIceCrack(fctx, cr.points, crackProgress, cr.alpha, cr.width);
      }

      // 4. Tiny hollow frozen air bubbles crystallizing as the frost front sweeps over each one
      fctx.save();
      for (const b of bubbles) {
        const local = localFrostAt(b.x, b.y, width, height, eased);
        if (local <= 0.04) continue;
        fctx.strokeStyle = `rgba(224, 242, 254, ${(b.alpha * local).toFixed(3)})`;
        fctx.fillStyle = `rgba(186, 230, 253, ${(b.alpha * 0.22 * local).toFixed(3)})`;
        fctx.lineWidth = 0.75;
        fctx.beginPath();
        fctx.arc(b.x, b.y, b.r * (0.65 + 0.35 * local), 0, Math.PI * 2);
        fctx.fill();
        fctx.stroke();
      }
      fctx.restore();

      // 5. Branching snowflake fern crystals growing early out of the corners & receding last
      const fernGrowth = Math.max(0, Math.min(1, eased / 0.78));
      for (const c of crystals) {
        drawFrostFern(fctx, c.x, c.y, c.angle, c.length, c.depth, fernGrowth, 0.84, c.seed);
      }

      // 6. Subtle floating ice dust specks visible wherever the pane is frozen
      for (const sp of specks) {
        sp.x += sp.vx * dt;
        sp.y += sp.vy * dt;
        if (sp.y < -2) {
          sp.y = height + 2;
          sp.x = Math.random() * width;
        }
        fctx.fillStyle = `rgba(240, 249, 255, ${sp.alpha.toFixed(3)})`;
        fctx.fillRect(sp.x, sp.y, sp.size, sp.size);
      }

      // Apply the unified corner-to-center (and center-to-corner) mask onto frostCanvas
      fctx.save();
      fctx.globalCompositeOperation = "destination-in";
      paintFrostMask(ectx, width, height, eased, 0);
      fctx.drawImage(edgeCanvas, 0, 0, width, height);
      fctx.restore();

      // Composite masked frost pane onto main canvas
      ctx.drawImage(frostCanvas, 0, 0, width, height);

      // 7. Delicate sparkling crystalline freeze-line hugging the live moving ice boundary
      if (eased > 0.03 && eased < 0.94) {
        const edgeStrength = Math.sin(eased * Math.PI) * 0.62;
        paintFrostMask(ectx, width, height, eased, 3.5);
        ectx.save();
        ectx.globalCompositeOperation = "destination-out";
        // Punch out already-frozen interior so only the crystalline rim remains
        const innerCut = Math.max(0, eased - 0.055);
        const { corners, rimAlpha, rimThickness } = getCornerFronts(width, height, innerCut);
        for (const c of corners) {
          const innerR = Math.max(0, c.inner * 0.96);
          const outerR = Math.max(innerR + 0.5, c.r - 2);
          const grad = ectx.createRadialGradient(c.x, c.y, innerR, c.x, c.y, outerR);
          grad.addColorStop(0, "rgba(0,0,0,1)");
          grad.addColorStop(1, "rgba(0,0,0,0)");
          ectx.fillStyle = grad;
          ectx.beginPath();
          ectx.arc(c.x, c.y, outerR, 0, Math.PI * 2);
          ectx.fill();
        }
        if (rimAlpha > 0.02) {
          const spread = Math.max(0, rimThickness - 3);
          ectx.fillStyle = `rgba(0,0,0,${Math.min(1, rimAlpha).toFixed(3)})`;
          ectx.fillRect(0, 0, width, spread);
          ectx.fillRect(0, height - spread, width, spread);
        }
        ectx.globalCompositeOperation = "source-in";
        const shimmer = ectx.createLinearGradient(0, 0, width, height);
        shimmer.addColorStop(0, `rgba(224, 242, 254, ${edgeStrength.toFixed(3)})`);
        shimmer.addColorStop(0.5, `rgba(186, 230, 253, ${(edgeStrength * 0.85).toFixed(3)})`);
        shimmer.addColorStop(1, `rgba(240, 249, 255, ${edgeStrength.toFixed(3)})`);
        ectx.fillStyle = shimmer;
        ectx.fillRect(0, 0, width, height);
        ectx.restore();
        ctx.drawImage(edgeCanvas, 0, 0, width, height);
      }

      // 8. Cartoonish Star Wars X-Wing vs TIE Fighter dogfight (emerges gently as frost nears full & retreats as center melts)
      const shipAlpha = Math.max(0, Math.min(1, (eased - 0.36) / 0.54));
      if (shipAlpha > 0.02) {
        ctx.save();
        ctx.globalAlpha = shipAlpha;

        for (const s of ships) {
          s.phase += 0.042 * dt;
          s.bank += 0.055 * dt;
          s.hitFlash = Math.max(0, s.hitFlash - 0.065 * dt);

          const other = ships.find((o) => o.team !== s.team) ?? s;
          const dx = other.x - s.x;
          const dy = other.y - s.y;

          const homeX = s.team === "rebel" ? width * 0.2 : width * 0.8;
          const targetY = height * 0.5 + Math.sin(s.phase * 1.45) * (height * 0.24);
          let desiredX = (homeX - s.x) * 0.04 + Math.cos(s.phase * 0.9) * 0.28;
          let desiredY = (targetY - s.y) * 0.08;

          if (s.x < 22) desiredX += 1.2;
          if (s.x > width - 22) desiredX -= 1.2;
          if (s.y < 14) desiredY += 1.2;
          if (s.y > height - 14) desiredY -= 1.2;

          s.vx += (desiredX - s.vx) * 0.09 * dt;
          s.vy += (desiredY - s.vy) * 0.1 * dt;
          const mag = Math.hypot(s.vx, s.vy) || 1;
          s.vx = (s.vx / mag) * s.speed * 0.72;
          s.vy = (s.vy / mag) * s.speed * 0.85;
          s.x += s.vx * dt;
          s.y += s.vy * dt;

          // Keep fighters facing each other with a playful tilt
          const aim = Math.atan2(dy, dx);
          s.angle = aim + Math.sin(s.phase * 1.6) * 0.12;

          s.trail.push({ x: s.x - Math.cos(s.angle) * 7, y: s.y - Math.sin(s.angle) * 7 });
          if (s.trail.length > 8) s.trail.shift();

          // Classic Star Wars twin pew-pew blaster bolts!
          s.fireCooldown -= dt;
          if (s.fireCooldown <= 0) {
            const fireAngle = Math.atan2(dy, dx) + (Math.random() - 0.5) * 0.12;
            const perpX = -Math.sin(fireAngle);
            const perpY = Math.cos(fireAngle);
            const spread = s.team === "rebel" ? 6.8 : 2.6;
            const spd = s.team === "rebel" ? 5.1 : 5.3;

            for (const side of [-1, 1]) {
              bolts.push({
                x: s.x + Math.cos(fireAngle) * 7 + perpX * side * spread,
                y: s.y + Math.sin(fireAngle) * 7 + perpY * side * spread,
                vx: Math.cos(fireAngle) * spd,
                vy: Math.sin(fireAngle) * spd,
                angle: fireAngle,
                life: 44,
                maxLife: 44,
                team: s.team,
                heavy: false,
              });
            }
            s.fireCooldown = 26 + Math.random() * 18;
          }

          // Occasional chunky heavy laser burst
          s.heavyCooldown -= dt;
          if (s.heavyCooldown <= 0) {
            const fireAngle = Math.atan2(dy, dx);
            bolts.push({
              x: s.x + Math.cos(fireAngle) * 9,
              y: s.y + Math.sin(fireAngle) * 9,
              vx: Math.cos(fireAngle) * 5.8,
              vy: Math.sin(fireAngle) * 5.8,
              angle: fireAngle,
              life: 46,
              maxLife: 46,
              team: s.team,
              heavy: true,
            });
            s.heavyCooldown = 84 + Math.random() * 44;
          }
        }

        // Draw chunky glowing red (Rebel) & emerald green (TIE) Star Wars blaster bolts
        for (let i = bolts.length - 1; i >= 0; i--) {
          const b = bolts[i];
          b.x += b.vx * dt;
          b.y += b.vy * dt;
          b.life -= dt;
          if (b.life <= 0 || b.x < -12 || b.x > width + 12 || b.y < -12 || b.y > height + 12) {
            bolts.splice(i, 1);
            continue;
          }

          // Check hit on opposing ship
          let hit = false;
          for (const s of ships) {
            if (s.team === b.team) continue;
            if (Math.hypot(s.x - b.x, s.y - b.y) < (b.heavy ? 12 : 9.5)) {
              s.hitFlash = 1;
              spawnPop(b.x, b.y, b.team, b.heavy);
              hit = true;
              break;
            }
          }
          if (hit) {
            bolts.splice(i, 1);
            continue;
          }

          const len = b.heavy ? 16 : 11;
          const thick = b.heavy ? 4.4 : 2.8;
          const glowColor = b.team === "rebel" ? "rgba(239, 68, 68, 0.92)" : "rgba(34, 197, 94, 0.92)";
          const midColor = b.team === "rebel" ? "#FF5C5C" : "#4ADE80";

          ctx.save();
          ctx.translate(b.x, b.y);
          ctx.rotate(b.angle);
          ctx.lineCap = "round";

          ctx.shadowColor = glowColor;
          ctx.shadowBlur = b.heavy ? 11 : 7;
          ctx.strokeStyle = midColor;
          ctx.lineWidth = thick + 1.4;
          ctx.beginPath();
          ctx.moveTo(-len * 0.65, 0);
          ctx.lineTo(len * 0.35, 0);
          ctx.stroke();

          ctx.shadowBlur = 0;
          ctx.strokeStyle = "#FFFFFF";
          ctx.lineWidth = b.heavy ? 2.1 : 1.3;
          ctx.beginPath();
          ctx.moveTo(-len * 0.52, 0);
          ctx.lineTo(len * 0.28, 0);
          ctx.stroke();
          ctx.restore();
        }

        // Draw fighters
        for (const s of ships) {
          if (s.team === "rebel") drawXWing(ctx, s);
          else drawTieFighter(ctx, s);
        }

        // Draw comic starburst pops
        for (let i = pops.length - 1; i >= 0; i--) {
          const pop = pops[i];
          pop.life -= dt;
          if (pop.life <= 0) {
            pops.splice(i, 1);
            continue;
          }
          drawComicPop(ctx, pop, shipAlpha);
        }

        // Draw chunky flying sparks
        for (let i = sparks.length - 1; i >= 0; i--) {
          const sp = sparks[i];
          sp.x += sp.vx * dt;
          sp.y += sp.vy * dt;
          sp.vx *= 0.94;
          sp.vy *= 0.94;
          sp.life -= dt;
          if (sp.life <= 0) {
            sparks.splice(i, 1);
            continue;
          }
          ctx.globalAlpha = shipAlpha * (sp.life / sp.maxLife);
          ctx.fillStyle = sp.color;
          ctx.beginPath();
          ctx.arc(sp.x, sp.y, sp.size, 0, Math.PI * 2);
          ctx.fill();
        }

        ctx.restore();
      }

      rafRef.current = requestAnimationFrame(tick);
    };

    rafRef.current = requestAnimationFrame(tick);

    return () => {
      // Let melt-out finish cleanly back into the corners to 0 before stopping
    };
  }, [shouldFreeze, prefersReduced]);

  useEffect(() => {
    return () => {
      if (rafRef.current !== null) {
        cancelAnimationFrame(rafRef.current);
        rafRef.current = null;
      }
    };
  }, []);

  const handlePointerMove = (e: React.MouseEvent<HTMLButtonElement>) => {
    if (prefersReduced) return;
    const rect = e.currentTarget.getBoundingClientRect();
    const dx = e.clientX - (rect.left + rect.width * 0.5);
    const dy = e.clientY - (rect.top + rect.height * 0.5);
    btnX.set(dx * 0.1);
    btnY.set(dy * 0.16);
  };

  const handlePointerLeave = () => {
    setEngaged(false);
    btnX.set(0);
    btnY.set(0);
  };

  // Smooth corner-to-center mask shared by the blurred frosted glass backdrop div
  const frostMaskCss = buildCornerMaskCss(btnSize.width, btnSize.height, visualFrost);
  const showGlassBackdrop = visualFrost > 0.004;
  // Smooth continuous glow & border tint interpolation (no abrupt threshold snap!)
  const borderColorMix = ready
    ? `rgba(${Math.round(56 + (186 - 56) * visualFrost)}, ${Math.round(189 + (230 - 189) * visualFrost)}, ${Math.round(248 + (253 - 248) * visualFrost)}, 0.8)`
    : `rgba(${Math.round(255 + (186 - 255) * visualFrost)}, ${Math.round(255 + (230 - 255) * visualFrost)}, ${Math.round(255 + (253 - 255) * visualFrost)}, ${(0.25 + 0.48 * visualFrost).toFixed(2)})`;
  const outerGlow = ready
    ? `0 0 ${Math.round(28 + 8 * visualFrost)}px rgba(${Math.round(56 + 69 * visualFrost)}, ${Math.round(189 + 22 * visualFrost)}, 252, ${(0.42 - 0.04 * visualFrost).toFixed(2)})`
    : visualFrost > 0.01
      ? `0 0 ${Math.round(28 * visualFrost)}px rgba(125, 211, 252, ${(0.3 * visualFrost).toFixed(2)})`
      : "none";

  // Smoothly blend label text color as frost closes over the center so it stays soft & legible under dark glass
  const labelLightness = Math.round(visualFrost * 100);
  const labelColor = ready
    ? `color-mix(in srgb, #F4F7FA ${labelLightness}%, #04101A)`
    : "#E2E8F0";

  return (
    <motion.button
      type="button"
      style={{
        x: springX,
        y: springY,
        borderColor: borderColorMix,
        boxShadow: outerGlow,
      }}
      onMouseEnter={() => {
        setEngaged(true);
        setIdleReached(false);
      }}
      onMouseMove={handlePointerMove}
      onMouseLeave={handlePointerLeave}
      onFocus={() => {
        setEngaged(true);
        setIdleReached(false);
      }}
      onBlur={() => setEngaged(false)}
      whileTap={{ scale: 0.975 }}
      onClick={onClick}
      className={cn(
        "group relative inline-flex h-[54px] w-full min-w-[248px] items-center justify-center overflow-hidden rounded-full border px-7 text-sm font-medium transition-colors duration-200 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-[#38BDF8] focus-visible:ring-offset-2 focus-visible:ring-offset-[#06080C] sm:w-auto",
        ready
          ? "bg-[#38BDF8] hover:bg-[#5CCBFA]"
          : "bg-white/[0.1] hover:bg-white/[0.14]",
        className
      )}
    >
      {/* Underlying sharp label — corners blur first through the advancing frost mask, center blurs last */}
      <span
        className="relative z-10 flex items-center gap-2 whitespace-nowrap tracking-[0.01em]"
        style={{
          color: labelColor,
          opacity: 1 - visualFrost * 0.42,
        }}
      >
        <span>{label}</span>
        <ArrowRight className="h-4 w-4 transition-transform duration-200 group-hover:translate-x-0.5" />
      </span>

      {/* Corner-to-center masked frosted glass pane (dark icy tint + constant blur so each frozen region blurs right as ice reaches it!) */}
      {showGlassBackdrop && (
        <div
          aria-hidden="true"
          className="pointer-events-none absolute inset-0 z-20 rounded-full"
          style={{
            background:
              "linear-gradient(155deg, rgba(11, 29, 46, 0.82) 0%, rgba(9, 23, 38, 0.88) 55%, rgba(14, 38, 58, 0.84) 100%)",
            backdropFilter: "blur(5.2px)",
            WebkitBackdropFilter: "blur(5.2px)",
            boxShadow:
              "inset 0 0 18px rgba(125, 211, 252, 0.56), inset 0 0 6px rgba(224, 242, 254, 0.48)",
            maskImage: frostMaskCss,
            WebkitMaskImage: frostMaskCss,
          }}
        />
      )}

      {/* Masked icy facets, hairline cracks, bubbles, corner ferns, shimmering freeze front & Star Wars dogfight */}
      <canvas
        ref={canvasRef}
        aria-hidden="true"
        className="pointer-events-none absolute inset-0 z-30 h-full w-full rounded-full"
      />
    </motion.button>
  );
}
