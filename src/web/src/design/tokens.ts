/**
 * Product design tokens.
 *
 * These sit above `src/viz/tokens.ts`, which owns the chart palette and whose
 * colour choices were contrast-checked against the real card surface. Nothing
 * here may redefine a surface the viz tokens were validated against, because
 * a mark's contrast figure is only meaningful against the surface it actually
 * renders on. Surfaces are therefore re-exported from there rather than
 * restated.
 *
 * What this file adds is the rest of the system: a fluid type scale, a spacing
 * rhythm, elevation, radii and motion — the parts that make an interface feel
 * considered rather than assembled.
 */

import { CHROME, INK, SURFACE } from '../viz/tokens'

export { CHROME, INK, SURFACE }

/**
 * Fluid display sizes. `clamp()` rather than breakpoints so headings scale
 * continuously — a heading that jumps at 900px reads as a template; one that
 * tracks the viewport reads as designed.
 */
export const TYPE = {
  display: 'clamp(2.6rem, 1.6rem + 3.6vw, 4.6rem)',
  h1: 'clamp(2rem, 1.4rem + 2.2vw, 3.1rem)',
  h2: 'clamp(1.55rem, 1.25rem + 1.1vw, 2.1rem)',
  h3: 'clamp(1.2rem, 1.08rem + 0.5vw, 1.45rem)',
  body: '0.95rem',
  small: '0.845rem',
  micro: '0.775rem',
} as const

/** Tracking tightens as size grows; loose tracking on display type reads cheap. */
export const TRACKING = {
  display: '-0.035em',
  heading: '-0.022em',
  body: '-0.006em',
  caps: '0.09em',
} as const

/** A 4px rhythm. Every gap in the product is a multiple of these. */
export const SPACE = {
  xs: 4,
  sm: 8,
  md: 16,
  lg: 24,
  xl: 40,
  xxl: 64,
  section: 96,
} as const

export const RADIUS = {
  sm: 8,
  md: 12,
  lg: 16,
  xl: 22,
  pill: 999,
} as const

/**
 * Elevation as layered shadow plus a hairline. On a dark plane a shadow alone
 * disappears, so each level pairs a shadow with a light top edge — the thing
 * that actually reads as "raised" against dark.
 */
export const ELEVATION = {
  flat: 'none',
  card: '0 1px 0 0 rgba(255,255,255,.045) inset, 0 2px 10px -4px rgba(0,0,0,.5)',
  raised:
    '0 1px 0 0 rgba(255,255,255,.06) inset, 0 12px 32px -12px rgba(0,0,0,.65)',
  float:
    '0 1px 0 0 rgba(255,255,255,.07) inset, 0 28px 60px -20px rgba(0,0,0,.75)',
  glow: '0 10px 32px -10px rgba(99,102,241,.45)',
} as const

/** Brand accents. Indigo leads; cyan is the secondary used sparingly. */
export const ACCENT = {
  primary: '#6366f1',
  primaryBright: '#818cf8',
  primaryDeep: '#4f46e5',
  secondary: '#22d3ee',
} as const

/**
 * Motion. Durations are short and easings are asymmetric — fast out, settled
 * in. Anything above ~420ms on a UI transition reads as lag rather than polish.
 */
export const MOTION = {
  fast: 0.18,
  base: 0.28,
  slow: 0.42,
  ease: [0.22, 1, 0.36, 1] as const,
  easeOut: [0.16, 1, 0.3, 1] as const,
  spring: { type: 'spring' as const, stiffness: 380, damping: 32, mass: 0.8 },
} as const

/** Surface washes used behind hero and section blocks. */
export const WASH = {
  hero: `radial-gradient(1100px 520px at 12% -12%, rgba(99,102,241,.20), transparent 62%),
         radial-gradient(820px 460px at 96% 4%, rgba(34,211,238,.10), transparent 58%)`,
  plane: `radial-gradient(1200px 600px at 12% -10%, rgba(99,102,241,.13), transparent 60%),
          radial-gradient(900px 500px at 100% 0%, rgba(34,211,238,.07), transparent 55%)`,
  card: 'linear-gradient(180deg, rgba(255,255,255,.028), rgba(255,255,255,0) 42%)',
} as const

/** Hairline borders at two strengths. */
export const LINE = {
  soft: 'rgba(255,255,255,.075)',
  base: CHROME.border,
  strong: 'rgba(255,255,255,.16)',
} as const

/**
 * Figures — counts, percentages, durations — must use tabular numerals or they
 * jitter as they tick. This is applied wherever a number updates live.
 */
export const NUMERIC = {
  fontVariantNumeric: 'tabular-nums',
  fontFeatureSettings: '"tnum" 1, "cv01" 1',
} as const

export const FONT_STACK =
  '"Inter var", Inter, system-ui, -apple-system, "Segoe UI", Roboto, sans-serif'

export const MONO_STACK =
  '"JetBrains Mono", "SFMono-Regular", Menlo, Consolas, "Liberation Mono", monospace'
