import { Box, Stack, Typography } from '@mui/material'
import { motion, useReducedMotion } from 'framer-motion'
import { CHROME, INK, SERIES_ONE, STATUS, STEP_DESCRIPTION, STEP_LABEL, SURFACE } from '../../viz/tokens'

export interface FlowStep {
  kind: string
  symbol: string
  line: number
  detail?: string
}

/**
 * The analysed path from source to sink.
 *
 * This is a diagram, not a chart: it shows a mechanism (how untrusted input
 * travels) rather than a magnitude. Laid out vertically so it holds any
 * number of steps at any width without clipping a label or overflowing the
 * card -- a horizontal rail would need to wrap, and wrapped rails read as
 * two separate flows.
 *
 * Colour is used only at the two endpoints, where it is redundant with the
 * "Source" and "Sink" words beside it.
 */
export function TaintFlow({
  steps,
  file,
  codeLines,
}: {
  steps: FlowStep[]
  file?: string | null
  codeLines?: string[]
}) {
  const reduceMotion = useReducedMotion()
  if (!steps?.length) return null

  const ROW = 64

  const colorFor = (kind: string, index: number) => {
    if (kind === 'sink') return STATUS.critical
    if (index === 0 || kind === 'source') return SERIES_ONE
    return INK.muted
  }

  return (
    <Box sx={{ position: 'relative', pt: 0.5 }}>
      {/* Connecting rail, drawn behind the nodes. */}
      <Box sx={{ position: 'absolute', left: 11, top: 18, bottom: 34, width: 2, overflow: 'hidden' }}>
        <motion.div
          initial={reduceMotion ? false : { scaleY: 0 }}
          animate={{ scaleY: 1 }}
          transition={{ duration: 0.6, ease: 'easeOut' }}
          style={{
            transformOrigin: 'top',
            width: 2,
            height: '100%',
            background: `linear-gradient(${SERIES_ONE}, ${STATUS.critical})`,
            opacity: 0.45,
          }}
        />
        {/* A packet travelling source -> sink, to make the direction legible.
            Suppressed entirely under prefers-reduced-motion. */}
        {!reduceMotion && steps.length > 1 && (
          <motion.div
            aria-hidden
            initial={{ top: '0%' }}
            animate={{ top: ['0%', '100%'] }}
            transition={{ duration: 2.4, repeat: Infinity, ease: 'easeInOut', repeatDelay: 0.5 }}
            style={{
              position: 'absolute',
              left: -3,
              width: 8,
              height: 8,
              borderRadius: '50%',
              background: '#ffffff',
              boxShadow: `0 0 10px 2px ${SERIES_ONE}`,
            }}
          />
        )}
      </Box>

      <Stack>
        {steps.map((step, index) => {
          const color = colorFor(step.kind, index)
          const isEndpoint = step.kind === 'sink' || step.kind === 'source' || index === 0
          const codeLine = codeLines?.[step.line - 1]?.trim()

          return (
            <motion.div
              key={`${step.kind}-${step.line}-${index}`}
              initial={reduceMotion ? false : { opacity: 0, x: -10 }}
              animate={{ opacity: 1, x: 0 }}
              transition={{ duration: 0.35, delay: 0.1 + index * 0.08 }}
            >
              <Stack direction="row" gap={1.75} sx={{ minHeight: ROW, position: 'relative' }}>
                {/* Node marker. At least 8px, with a 2px surface ring so it
                    stays separate from the rail it overlaps. */}
                <Box sx={{ pt: 1.25, flexShrink: 0, zIndex: 1 }}>
                  <Box
                    sx={{
                      width: isEndpoint ? 24 : 18,
                      height: isEndpoint ? 24 : 18,
                      ml: isEndpoint ? 0 : '3px',
                      borderRadius: '50%',
                      bgcolor: isEndpoint ? `${color}2e` : SURFACE.card,
                      border: `2px solid ${color}`,
                      boxShadow: `0 0 0 2px ${SURFACE.card}`,
                      display: 'grid',
                      placeItems: 'center',
                    }}
                  >
                    <Box sx={{ width: 6, height: 6, borderRadius: '50%', bgcolor: color }} />
                  </Box>
                </Box>

                <Box sx={{ pb: 2, minWidth: 0, flex: 1 }}>
                  <Stack direction="row" alignItems="center" gap={1} flexWrap="wrap">
                    <Typography sx={{ fontSize: 12.5, fontWeight: 700, color, letterSpacing: 0.3 }}>
                      {STEP_LABEL[step.kind] ?? step.kind}
                    </Typography>
                    {file && (
                      <Typography sx={{ fontSize: 11.5, color: INK.muted, fontVariantNumeric: 'tabular-nums' }}>
                        {file}:{step.line}
                      </Typography>
                    )}
                  </Stack>

                  <Typography sx={{ fontSize: 12.5, color: INK.secondary, mt: 0.25 }}>
                    {step.detail || STEP_DESCRIPTION[step.kind] || ''}
                  </Typography>

                  <Box
                    component="code"
                    sx={{
                      display: 'inline-block',
                      mt: 0.75,
                      px: 1,
                      py: 0.4,
                      maxWidth: '100%',
                      borderRadius: 1,
                      bgcolor: 'rgba(255,255,255,0.045)',
                      border: `1px solid ${CHROME.border}`,
                      fontFamily: 'ui-monospace, SFMono-Regular, Menlo, Consolas, monospace',
                      fontSize: 12,
                      color: INK.primary,
                      overflowX: 'auto',
                      whiteSpace: 'pre',
                    }}
                  >
                    {codeLine || step.symbol}
                  </Box>
                </Box>
              </Stack>
            </motion.div>
          )
        })}
      </Stack>
    </Box>
  )
}

/** A compact one-line rendering of the step kinds, for list rows. */
export function FlowSummary({ steps }: { steps: FlowStep[] }) {
  if (!steps?.length) return null
  return (
    <Stack direction="row" alignItems="center" gap={0.5} flexWrap="wrap">
      {steps.map((step, index) => (
        <Stack key={index} direction="row" alignItems="center" gap={0.5}>
          <Typography
            sx={{
              fontSize: 11,
              px: 0.65,
              py: 0.15,
              borderRadius: 0.75,
              bgcolor: 'rgba(255,255,255,0.05)',
              border: `1px solid ${CHROME.border}`,
              color:
                step.kind === 'sink'
                  ? STATUS.critical
                  : step.kind === 'source'
                    ? SERIES_ONE
                    : INK.muted,
            }}
          >
            {STEP_LABEL[step.kind] ?? step.kind}
          </Typography>
          {index < steps.length - 1 && (
            <Box component="span" sx={{ color: INK.muted, fontSize: 11 }}>
              →
            </Box>
          )}
        </Stack>
      ))}
    </Stack>
  )
}
