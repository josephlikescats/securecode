import { ReactNode, useEffect, useRef, useState } from 'react'
import { Box, Chip, IconButton, Stack, Table, TableBody, TableCell, TableHead, TableRow, Tooltip, Typography } from '@mui/material'
import { ErrorOutline, ReportProblemOutlined, WarningAmberOutlined, InfoOutlined, TableRowsOutlined, BarChartOutlined } from '@mui/icons-material'
import { motion, useInView, useReducedMotion } from 'framer-motion'
import { CHROME, INK, SEVERITY_STATUS, STATUS, SURFACE } from '../../viz/tokens'

/* ------------------------------------------------------------------ *
 * Severity chip
 *
 * A status colour never carries meaning alone, so every chip pairs the
 * colour with an icon and the severity word.
 * ------------------------------------------------------------------ */

const SEVERITY_ICON: Record<string, ReactNode> = {
  critical: <ErrorOutline sx={{ fontSize: 15 }} />,
  high: <ReportProblemOutlined sx={{ fontSize: 15 }} />,
  medium: <WarningAmberOutlined sx={{ fontSize: 15 }} />,
  low: <InfoOutlined sx={{ fontSize: 15 }} />,
  info: <InfoOutlined sx={{ fontSize: 15 }} />,
}

export function SeverityChip({ severity, size = 'small' }: { severity: string; size?: 'small' | 'medium' }) {
  const role = SEVERITY_STATUS[severity] ?? 'good'
  const color = STATUS[role]
  return (
    <Chip
      size={size}
      icon={<Box sx={{ display: 'flex', color: `${color} !important`, ml: 0.75 }}>{SEVERITY_ICON[severity] ?? SEVERITY_ICON.low}</Box>}
      label={severity}
      sx={{
        color,
        textTransform: 'capitalize',
        fontWeight: 600,
        letterSpacing: 0.2,
        bgcolor: `${color}1f`,
        border: `1px solid ${color}4d`,
        '& .MuiChip-label': { pl: 0.75 },
      }}
    />
  )
}

/* ------------------------------------------------------------------ *
 * Count-up value
 *
 * Stat-tile values use proportional figures: tabular-nums makes a large
 * standalone number read loose. Respects prefers-reduced-motion.
 * ------------------------------------------------------------------ */

export function CountUp({ value, duration = 900 }: { value: number; duration?: number }) {
  const [shown, setShown] = useState(0)
  const reduceMotion = useReducedMotion()
  const ref = useRef<HTMLSpanElement>(null)
  const inView = useInView(ref, { once: true, margin: '-40px' })

  useEffect(() => {
    if (reduceMotion || !inView) {
      setShown(value)
      return
    }
    let frame = 0
    const start = performance.now()
    const from = 0
    const tick = (now: number) => {
      const t = Math.min(1, (now - start) / duration)
      // easeOutCubic: fast arrival, settled finish.
      const eased = 1 - Math.pow(1 - t, 3)
      setShown(Math.round(from + (value - from) * eased))
      if (t < 1) frame = requestAnimationFrame(tick)
    }
    frame = requestAnimationFrame(tick)
    return () => cancelAnimationFrame(frame)
  }, [value, duration, reduceMotion, inView])

  return <span ref={ref}>{shown.toLocaleString()}</span>
}

/* ------------------------------------------------------------------ *
 * Card shell with staggered entrance
 * ------------------------------------------------------------------ */

export function VizCard({
  title,
  subtitle,
  action,
  children,
  delay = 0,
  minHeight,
}: {
  title?: string
  subtitle?: string
  action?: ReactNode
  children: ReactNode
  delay?: number
  minHeight?: number
}) {
  const reduceMotion = useReducedMotion()
  return (
    <motion.div
      initial={reduceMotion ? false : { opacity: 0, y: 14 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.45, delay, ease: [0.22, 0.61, 0.36, 1] }}
      style={{ height: '100%' }}
    >
      <Box
        sx={{
          height: '100%',
          minHeight,
          p: 2.5,
          borderRadius: 3,
          bgcolor: SURFACE.card,
          border: `1px solid ${CHROME.border}`,
          display: 'flex',
          flexDirection: 'column',
          position: 'relative',
          overflow: 'hidden',
          transition: 'border-color .25s ease, transform .25s ease',
          '&:hover': { borderColor: 'rgba(255,255,255,0.18)' },
        }}
      >
        {(title || action) && (
          <Stack direction="row" alignItems="flex-start" justifyContent="space-between" gap={1} sx={{ mb: subtitle ? 0.25 : 1.5 }}>
            <Box>
              {title && (
                <Typography sx={{ fontSize: 13, fontWeight: 700, letterSpacing: 0.6, textTransform: 'uppercase', color: INK.secondary }}>
                  {title}
                </Typography>
              )}
              {subtitle && (
                <Typography sx={{ fontSize: 12.5, color: INK.muted, mt: 0.25 }}>{subtitle}</Typography>
              )}
            </Box>
            {action}
          </Stack>
        )}
        <Box sx={{ flex: 1, minHeight: 0, mt: title ? 1.5 : 0 }}>{children}</Box>
      </Box>
    </motion.div>
  )
}

/* ------------------------------------------------------------------ *
 * Chart / table toggle
 *
 * Every chart ships a table twin: a tooltip must never be the only way to
 * read a value.
 * ------------------------------------------------------------------ */

export function ViewToggle({ showTable, onToggle }: { showTable: boolean; onToggle: () => void }) {
  return (
    <Tooltip title={showTable ? 'Show chart' : 'Show values as a table'}>
      <IconButton
        onClick={onToggle}
        size="small"
        aria-label={showTable ? 'Show chart' : 'Show table view'}
        sx={{ color: INK.muted, width: 32, height: 32, '&:hover': { color: INK.primary } }}
      >
        {showTable ? <BarChartOutlined sx={{ fontSize: 18 }} /> : <TableRowsOutlined sx={{ fontSize: 18 }} />}
      </IconButton>
    </Tooltip>
  )
}

export function ValueTable({ rows, headers }: { rows: (string | number)[][]; headers: [string, string] }) {
  return (
    <Table size="small" aria-label={`${headers[0]} by ${headers[1]}`}>
      <TableHead>
        <TableRow>
          {headers.map((header, index) => (
            <TableCell
              key={header}
              align={index === 1 ? 'right' : 'left'}
              sx={{ color: INK.muted, borderColor: CHROME.grid, fontSize: 12, py: 0.75 }}
            >
              {header}
            </TableCell>
          ))}
        </TableRow>
      </TableHead>
      <TableBody>
        {rows.map((row) => (
          <TableRow key={String(row[0])}>
            <TableCell sx={{ color: INK.secondary, borderColor: CHROME.grid, fontSize: 13, py: 0.6, textTransform: 'capitalize' }}>
              {row[0]}
            </TableCell>
            <TableCell
              align="right"
              sx={{ color: INK.primary, borderColor: CHROME.grid, fontSize: 13, py: 0.6, fontVariantNumeric: 'tabular-nums' }}
            >
              {row[1]}
            </TableCell>
          </TableRow>
        ))}
      </TableBody>
    </Table>
  )
}

/* ------------------------------------------------------------------ *
 * Tooltip surface, shared by every chart
 * ------------------------------------------------------------------ */

export function ChartTooltip({ label, value, unit }: { label: string; value: number | string; unit?: string }) {
  return (
    <Box
      sx={{
        px: 1.25,
        py: 0.85,
        borderRadius: 1.5,
        bgcolor: SURFACE.raised,
        border: `1px solid ${CHROME.border}`,
        boxShadow: '0 8px 24px rgba(0,0,0,.45)',
      }}
    >
      <Typography sx={{ fontSize: 12, color: INK.muted, textTransform: 'capitalize' }}>{label}</Typography>
      <Typography sx={{ fontSize: 15, fontWeight: 700, color: INK.primary }}>
        {value}
        {unit ? <span style={{ fontSize: 12, color: INK.muted, marginLeft: 4 }}>{unit}</span> : null}
      </Typography>
    </Box>
  )
}

/** Holds the previous render at reduced opacity instead of flashing a skeleton. */
export function Refetching({ active, children }: { active: boolean; children: ReactNode }) {
  return (
    <Box sx={{ opacity: active ? 0.45 : 1, transition: 'opacity .2s ease', height: '100%' }}>
      {children}
    </Box>
  )
}

export function EmptyPlot({ message }: { message: string }) {
  return (
    <Stack alignItems="center" justifyContent="center" sx={{ height: '100%', minHeight: 120 }}>
      <Typography sx={{ fontSize: 13, color: INK.muted, textAlign: 'center' }}>{message}</Typography>
    </Stack>
  )
}
