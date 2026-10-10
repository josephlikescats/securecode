import { useState } from 'react'
import { Box, Stack, Typography } from '@mui/material'
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  LabelList,
  ResponsiveContainer,
  Tooltip as RTooltip,
  XAxis,
  YAxis,
} from 'recharts'
import { CHROME, INK, MARK, SERIES_ONE, SEVERITY_ORDER, severityColor } from '../../viz/tokens'
import { ChartTooltip, EmptyPlot, ValueTable, ViewToggle, VizCard } from './Primitives'

const AXIS_TICK = { fill: INK.muted, fontSize: 11.5 }

/* ------------------------------------------------------------------ *
 * Severity distribution
 *
 * Horizontal bars, not a donut: four ordered tiers with values that are
 * routinely close, which a pie cannot be read from. Severity is named on
 * the axis, so the ordinal ramp is a redundant depth cue, never the only
 * carrier of identity. No legend -- one measure, title names it.
 * ------------------------------------------------------------------ */

export function SeverityChart({
  counts,
  delay = 0,
}: {
  counts: Record<string, number>
  delay?: number
}) {
  const [showTable, setShowTable] = useState(false)
  const data = SEVERITY_ORDER.map((name) => ({ name, value: counts[name] ?? 0 }))
  const total = data.reduce((sum, row) => sum + row.value, 0)

  return (
    <VizCard
      title="Findings by severity"
      subtitle={total ? `${total} open across four tiers` : undefined}
      action={<ViewToggle showTable={showTable} onToggle={() => setShowTable((v) => !v)} />}
      delay={delay}
      minHeight={260}
    >
      {!total ? (
        <EmptyPlot message="No findings yet. Run a scan to populate this chart." />
      ) : showTable ? (
        <ValueTable headers={['Severity', 'Findings']} rows={data.map((row) => [row.name, row.value])} />
      ) : (
        // Height covers the plot plus the axis band, so the card never gains
        // its own nested scrollbar.
        <ResponsiveContainer width="100%" height={190}>
          <BarChart data={data} layout="vertical" margin={{ top: 4, right: 36, bottom: 0, left: 4 }} barCategoryGap={MARK.gap * 3}>
            <CartesianGrid horizontal={false} stroke={CHROME.grid} strokeWidth={1} />
            <XAxis type="number" tick={AXIS_TICK} axisLine={false} tickLine={false} allowDecimals={false} />
            <YAxis
              type="category"
              dataKey="name"
              tick={{ ...AXIS_TICK, textTransform: 'capitalize' } as object}
              axisLine={{ stroke: CHROME.axis }}
              tickLine={false}
              width={74}
            />
            <RTooltip
              cursor={{ fill: 'rgba(255,255,255,0.04)' }}
              content={({ active, payload }) =>
                active && payload?.length ? (
                  <ChartTooltip label={String(payload[0].payload.name)} value={Number(payload[0].value)} unit="findings" />
                ) : null
              }
            />
            <Bar dataKey="value" radius={[0, MARK.radius, MARK.radius, 0]} barSize={18} isAnimationActive>
              {data.map((row) => (
                <Cell key={row.name} fill={severityColor(row.name)} />
              ))}
              {/* Direct labels on four bars: few enough to read, so the value
                  is never tooltip-gated. */}
              <LabelList dataKey="value" position="right" fill={INK.secondary} fontSize={12} />
            </Bar>
          </BarChart>
        </ResponsiveContainer>
      )}
    </VizCard>
  )
}

/* ------------------------------------------------------------------ *
 * CWE distribution
 *
 * One measure across categories, so a single hue: giving each bar its own
 * colour would restate the axis label and burn the categorical ramp.
 * ------------------------------------------------------------------ */

export function CweChart({
  byCwe,
  delay = 0,
  limit = 7,
}: {
  byCwe: Record<string, number>
  delay?: number
  limit?: number
}) {
  const [showTable, setShowTable] = useState(false)
  const entries = Object.entries(byCwe).sort((a, b) => b[1] - a[1])
  // Past roughly seven classes adjacent bands blur, so the tail folds up.
  const head = entries.slice(0, limit)
  const tail = entries.slice(limit)
  const data = [
    ...head.map(([name, value]) => ({ name, value })),
    ...(tail.length ? [{ name: `Other (${tail.length})`, value: tail.reduce((sum, [, v]) => sum + v, 0) }] : []),
  ]

  return (
    <VizCard
      title="Weakness classes"
      subtitle={entries.length ? `${entries.length} distinct CWEs` : undefined}
      action={<ViewToggle showTable={showTable} onToggle={() => setShowTable((v) => !v)} />}
      delay={delay}
      minHeight={260}
    >
      {!data.length ? (
        <EmptyPlot message="No weakness classes recorded yet." />
      ) : showTable ? (
        <ValueTable headers={['CWE', 'Findings']} rows={entries.map(([name, value]) => [name, value])} />
      ) : (
        <ResponsiveContainer width="100%" height={Math.max(190, data.length * 30)}>
          <BarChart data={data} layout="vertical" margin={{ top: 4, right: 36, bottom: 0, left: 4 }} barCategoryGap={MARK.gap * 3}>
            <CartesianGrid horizontal={false} stroke={CHROME.grid} strokeWidth={1} />
            <XAxis type="number" tick={AXIS_TICK} axisLine={false} tickLine={false} allowDecimals={false} />
            <YAxis
              type="category"
              dataKey="name"
              tick={AXIS_TICK}
              axisLine={{ stroke: CHROME.axis }}
              tickLine={false}
              width={96}
            />
            <RTooltip
              cursor={{ fill: 'rgba(255,255,255,0.04)' }}
              content={({ active, payload }) =>
                active && payload?.length ? (
                  <ChartTooltip label={String(payload[0].payload.name)} value={Number(payload[0].value)} unit="findings" />
                ) : null
              }
            />
            <Bar dataKey="value" fill={SERIES_ONE} radius={[0, MARK.radius, MARK.radius, 0]} barSize={16}>
              <LabelList dataKey="value" position="right" fill={INK.secondary} fontSize={12} />
            </Bar>
          </BarChart>
        </ResponsiveContainer>
      )}
    </VizCard>
  )
}

/* ------------------------------------------------------------------ *
 * Findings per scan, over time
 *
 * One series, so no legend; the endpoint is direct-labelled rather than
 * every point.
 * ------------------------------------------------------------------ */

export interface TrendPoint {
  label: string
  findings: number
  ms: number
  file?: string | null
}

export function TrendChart({ points, delay = 0 }: { points: TrendPoint[]; delay?: number }) {
  const [showTable, setShowTable] = useState(false)
  const last = points.length ? points[points.length - 1] : undefined

  return (
    <VizCard
      title="Findings per scan"
      // "this session" is left over from the sessionStorage era; history is
      // durable now. The count is also the page size of the request behind
      // it, so it is described as the window it is, not as a total.
      subtitle={points.length ? `last ${points.length} scans` : undefined}
      action={<ViewToggle showTable={showTable} onToggle={() => setShowTable((v) => !v)} />}
      delay={delay}
      minHeight={240}
    >
      {points.length < 2 ? (
        <EmptyPlot
          message={
            points.length === 1
              ? 'One scan recorded. A trend needs at least two.'
              : 'No scans recorded yet.'
          }
        />
      ) : showTable ? (
        <ValueTable headers={['Scan', 'Findings']} rows={points.map((p) => [p.label, p.findings])} />
      ) : (
        <>
          <Stack direction="row" alignItems="baseline" gap={1} sx={{ mb: 1 }}>
            <Typography sx={{ fontSize: 26, fontWeight: 700, color: INK.primary, lineHeight: 1 }}>
              {last?.findings ?? 0}
            </Typography>
            <Typography sx={{ fontSize: 12.5, color: INK.muted }}>in the most recent scan</Typography>
          </Stack>
          <ResponsiveContainer width="100%" height={150}>
            <AreaChart data={points} margin={{ top: 6, right: 10, bottom: 0, left: -18 }}>
              <defs>
                <linearGradient id="trendFill" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="0%" stopColor={SERIES_ONE} stopOpacity={0.35} />
                  <stop offset="100%" stopColor={SERIES_ONE} stopOpacity={0.02} />
                </linearGradient>
              </defs>
              <CartesianGrid vertical={false} stroke={CHROME.grid} strokeWidth={1} />
              <XAxis dataKey="label" tick={AXIS_TICK} axisLine={{ stroke: CHROME.axis }} tickLine={false} />
              <YAxis tick={AXIS_TICK} axisLine={false} tickLine={false} allowDecimals={false} width={34} />
              <RTooltip
                cursor={{ stroke: CHROME.axis, strokeWidth: 1 }}
                content={({ active, payload }) =>
                  active && payload?.length ? (
                    <ChartTooltip
                      label={
                        payload[0].payload.file
                          ? `${payload[0].payload.label} - ${payload[0].payload.file}`
                          : String(payload[0].payload.label)
                      }
                      value={Number(payload[0].value)}
                      unit="findings"
                    />
                  ) : null
                }
              />
              {/*
                `monotone` interpolates between integer counts, which drew a
                run of 0s and 1s as a smooth wave that reads as decoration
                rather than data. A finding count is a step.
              */}
              <Area
                type="stepAfter"
                dataKey="findings"
                stroke={SERIES_ONE}
                strokeWidth={MARK.stroke}
                fill="url(#trendFill)"
                dot={false}
                activeDot={{ r: MARK.marker / 2 + 1, strokeWidth: 2, stroke: '#121a2e' }}
              />
            </AreaChart>
          </ResponsiveContainer>
        </>
      )}
    </VizCard>
  )
}

/* ------------------------------------------------------------------ *
 * Language mix -- a proportion bar, read at a glance
 * ------------------------------------------------------------------ */

export function LanguageBar({ byLanguage }: { byLanguage: Record<string, number> }) {
  const entries = Object.entries(byLanguage).filter(([, v]) => v > 0)
  const total = entries.reduce((sum, [, v]) => sum + v, 0)
  if (!total) return <EmptyPlot message="No language breakdown yet." />

  return (
    <Box>
      <Stack direction="row" sx={{ height: 10, borderRadius: 999, overflow: 'hidden', gap: `${MARK.gap}px` }}>
        {entries.map(([name, value], index) => (
          <Box
            key={name}
            title={`${name}: ${value}`}
            sx={{
              width: `${(value / total) * 100}%`,
              bgcolor: index === 0 ? SERIES_ONE : `${SERIES_ONE}${index === 1 ? '99' : '55'}`,
            }}
          />
        ))}
      </Stack>
      <Stack direction="row" gap={2} flexWrap="wrap" sx={{ mt: 1.25 }}>
        {entries.map(([name, value], index) => (
          <Stack key={name} direction="row" alignItems="center" gap={0.75}>
            <Box
              sx={{
                width: 8,
                height: 8,
                borderRadius: '50%',
                bgcolor: index === 0 ? SERIES_ONE : `${SERIES_ONE}${index === 1 ? '99' : '55'}`,
              }}
            />
            <Typography sx={{ fontSize: 12.5, color: INK.secondary }}>
              {name} <span style={{ color: INK.muted }}>{value}</span>
            </Typography>
          </Stack>
        ))}
      </Stack>
    </Box>
  )
}
