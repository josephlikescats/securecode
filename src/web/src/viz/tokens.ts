/**
 * Visualization tokens.
 *
 * Every colour here was checked with the palette validator against the actual
 * card surface this dashboard renders on (#121a2e), not against a default:
 *
 *   single hue  #3987e5                              -> all checks pass
 *   ordinal     #9ec5f4 #5598e7 #2a78d6 #184f95      -> monotone L, gaps, contrast
 *   status      #d03b3b #ec835a #fab219 #0ca30c      -> all >= 3:1 vs surface
 *
 * The conventional red -> orange -> amber severity ramp was tried first and
 * rejected: adjacent pairs measured normal-vision dE 13.6 and deutan dE 2.2,
 * i.e. genuinely hard to tell apart. Severity is therefore carried by the
 * axis label, with a single-hue ordinal ramp as a redundant depth cue only.
 * Status hues survive solely on chips, where they always ship with an icon
 * and a text label.
 */

export const SURFACE = {
  /** Page plane, behind the cards. */
  plane: '#0a0f1c',
  /** Chart surface. All contrast figures above are measured against this. */
  card: '#121a2e',
  /** Raised surface for popovers and tooltips. */
  raised: '#18223a',
} as const

export const INK = {
  primary: '#ffffff',
  secondary: '#c3c2b7',
  /** Axis ticks and labels. */
  muted: '#8b93a7',
} as const

export const CHROME = {
  /** Solid hairline, one shade off the surface. Never dashed. */
  grid: '#1f2940',
  /** Baseline and axis rule, slightly stronger than the grid. */
  axis: '#2c3750',
  border: 'rgba(255,255,255,0.10)',
} as const

/** One series. Used for every single-measure bar and area. */
export const SERIES_ONE = '#3987e5'

/**
 * Ordinal ramp, light -> dark. Index 0 is the most severe, so the most severe
 * tier is the most prominent against a dark surface.
 */
export const SEVERITY_RAMP = ['#9ec5f4', '#5598e7', '#2a78d6', '#184f95'] as const

export const SEVERITY_ORDER = ['critical', 'high', 'medium', 'low'] as const
export type SeverityName = (typeof SEVERITY_ORDER)[number]

export function severityColor(name: string): string {
  const index = SEVERITY_ORDER.indexOf(name as SeverityName)
  return index === -1 ? SEVERITY_RAMP[3] : SEVERITY_RAMP[index]
}

/** Reserved status palette. Never used as a series colour. */
export const STATUS = {
  critical: '#d03b3b',
  serious: '#ec835a',
  warning: '#fab219',
  good: '#0ca30c',
} as const

/** Severity -> status role, for chips. Chips always carry an icon and a label. */
export const SEVERITY_STATUS: Record<string, keyof typeof STATUS> = {
  critical: 'critical',
  high: 'serious',
  medium: 'warning',
  low: 'good',
  info: 'good',
}

/** Mark geometry, from the mark spec. */
export const MARK = {
  /** Rounded data-end on bars; the baseline end stays square. */
  radius: 4,
  /** Line and area stroke. */
  stroke: 2,
  /** Minimum marker diameter. */
  marker: 8,
  /** Surface gap between adjacent fills, in px. */
  gap: 2,
  /** Minimum pointer hit target. */
  hit: 24,
} as const

/** Flow-step vocabulary, rendered in the taint-path diagram. */
export const STEP_LABEL: Record<string, string> = {
  source: 'Source',
  assign: 'Assigned',
  concat: 'Concatenated',
  format: 'Interpolated',
  index: 'Indexed',
  attribute: 'Property read',
  call_return: 'Returned',
  arg_pass: 'Passed to callee',
  sink: 'Sink',
}

export const STEP_DESCRIPTION: Record<string, string> = {
  source: 'Untrusted input enters here',
  assign: 'Carried into another binding',
  concat: 'Joined into a larger string',
  format: 'Interpolated into a template',
  index: 'Read out of a container',
  attribute: 'Read off an object',
  call_return: 'Passed through a call',
  arg_pass: 'Handed to another function',
  sink: 'Reaches the dangerous operation',
}
