import { useMemo, useState } from 'react'
import { Link as RouterLink } from 'react-router-dom'
import {
  Box,
  Button,
  Collapse,
  Divider,
  Grid,
  IconButton,
  InputAdornment,
  MenuItem,
  Select,
  Stack,
  TextField,
  Tooltip,
  Typography,
} from '@mui/material'
import {
  PlayArrow,
  SearchOutlined,
  ExpandMore,
  BoltOutlined,
  ShieldOutlined,
  CodeOutlined,
  SpeedOutlined,
  AccountTreeOutlined,
  RefreshOutlined,
} from '@mui/icons-material'
import { useQuery } from '@tanstack/react-query'
import { motion, useReducedMotion } from 'framer-motion'
import axios from '../api/client'
import { CHROME, INK, SEVERITY_ORDER, SERIES_ONE, STATUS, SURFACE } from '../viz/tokens'
import { MONO_STACK } from '../design/tokens'
import { CountUp, Refetching, SeverityChip, VizCard } from '../components/viz/Primitives'
import { CweChart, LanguageBar, SeverityChart, TrendChart, TrendPoint } from '../components/viz/Charts'
import { FlowSummary, TaintFlow } from '../components/viz/TaintFlow'

interface Health {
  status: string
  version: string
  engine: string
  languages: string[]
  ml_enabled: boolean
}

interface Stats {
  total_scans: number
  vulnerabilities_found: number
  scans_not_parsed?: number
  lines_scanned: number
  mean_scan_time_ms: number
  engine: string
  by_severity: Record<string, number>
  by_category: Record<string, number>
  by_cwe: Record<string, number>
}

interface HistoryRow {
  scan_id: string
  file_path: string | null
  language: string
  findings: number
  lines_scanned: number
  scan_time_ms: number
  scanned_at: string | null
  by_severity: Record<string, number>
}

interface Finding {
  id: string
  occurrences?: number
  severity: string
  category: string
  title: string
  description: string
  line_number: number
  cwe_id?: string | null
  confidence: number
  remediation?: string | null
  invariant?: string | null
  source_line?: number | null
  sink_line?: number | null
  source_symbol?: string | null
  sink_callee?: string | null
  function_name?: string | null
  file_path?: string | null
  code_snippet?: string
  flow?: { kind: string; symbol: string; line: number; detail?: string }[]
}

/**
 * A stable, unique identity for a findings row.
 *
 * `finding.id` is `{rule}_{line}`, which is not unique across files: the same
 * rule firing on line 8 of two different files yields one id for two rows.
 * React warned about the duplicate key, and the expand state was shared, so
 * opening one row opened the other as well.
 */
function rowKey(finding: Finding): string {
  return `${finding.file_path ?? '<input>'}:${finding.id}`
}


const REFRESH_MS = 15000

export default function Dashboard() {
  const reduceMotion = useReducedMotion()
  const [severityFilter, setSeverityFilter] = useState('all')
  const [search, setSearch] = useState('')
  const [expanded, setExpanded] = useState<string | null>(null)

  const health = useQuery<Health>({
    queryKey: ['health'],
    queryFn: async () => (await axios.get('/health')).data,
    refetchInterval: REFRESH_MS,
    retry: 1,
  })

  const stats = useQuery<Stats>({
    queryKey: ['stats'],
    queryFn: async () => (await axios.get('/api/v1/stats')).data,
    refetchInterval: REFRESH_MS,
    enabled: !health.isError,
  })

  const history = useQuery<{ scans: HistoryRow[] }>({
    queryKey: ['history'],
    queryFn: async () => (await axios.get('/api/v1/history?limit=12')).data,
    refetchInterval: REFRESH_MS,
    enabled: !health.isError,
  })

  /**
   * Open findings across recent scans, not just the newest one.
   *
   * Reading the latest scan alone produced a visible contradiction: the
   * header counted every finding in history while this panel counted only
   * the last scan's, so a clean scan after a dirty one rendered "3 open
   * findings" above "no findings". /api/v1/findings answers the question
   * the page is actually asking.
   */
  const open = useQuery<{
    findings: Finding[]
    count: number
    truncated: boolean
    occurrences: number
    grouped: boolean
  }>({
    queryKey: ['findings'],
    queryFn: async () => (await axios.get('/api/v1/findings?limit=200')).data,
    refetchInterval: REFRESH_MS,
  })

  const findings: Finding[] = useMemo(() => {
    if (open.data?.findings?.length) return open.data.findings
    try {
      // Falls back to this browser session only when the API has nothing,
      // so a scan run before the server restarted is still visible.
      const stored = sessionStorage.getItem('securecode.latestScan')
      if (stored) return (JSON.parse(stored).findings ?? []) as Finding[]
    } catch {
      /* a corrupt session entry must not take the page down */
    }
    return []
  }, [open.data])

  /** How many rows the grouping removed; 0 when every issue was seen once. */
  const repeats = (open.data?.occurrences ?? 0) - (open.data?.count ?? 0)

  const filtered = useMemo(() => {
    const needle = search.trim().toLowerCase()
    return findings.filter((finding) => {
      if (severityFilter !== 'all' && finding.severity !== severityFilter) return false
      if (!needle) return true
      return `${finding.title} ${finding.description} ${finding.cwe_id ?? ''} ${finding.function_name ?? ''}`
        .toLowerCase()
        .includes(needle)
    })
  }, [findings, severityFilter, search])

  const trend: TrendPoint[] = useMemo(() => {
    const scans = history.data?.scans ?? []
    // History arrives newest-first; a trend reads left to right in time.
    // Labelling by file name mixed "#3" and "app.py" on one axis, and gave
    // every scan of the same file an identical tick. The axis is ordinal, so
    // it is numbered; the file belongs in the tooltip, where it identifies a
    // point instead of competing with the ordering.
    return [...scans].reverse().map((scan, index) => ({
      label: `#${index + 1}`,
      file: scan.file_path?.split('/').pop() ?? null,
      findings: scan.findings,
      ms: scan.scan_time_ms,
    }))
  }, [history.data])

  /**
   * Every count on this page describes the same set: the open issues listed
   * below.
   *
   * These read `stats.by_severity`, which aggregates raw per-scan rows in
   * SQL. Once the list started grouping repeats, the two disagreed on screen
   * -- "13 open" in the header above "9 open" in the panel, from the same
   * data. Deriving them from the rendered list keeps the page internally
   * consistent; `stats` still supplies what it alone knows (scans, lines,
   * timing), which is not a finding count.
   */
  const severityCounts = countBy(findings, (f) => f.severity)
  const cweCounts = countBy(findings, (f) => f.cwe_id ?? 'unmapped')
  const languageCounts = useMemo(() => {
    const rows = history.data?.scans ?? []
    return countBy(rows, (row) => row.language)
  }, [history.data])

  const urgent = (severityCounts.critical ?? 0) + (severityCounts.high ?? 0)
  const offline = health.isError

  return (
    <Box>
      {/* ---------------- hero ---------------- */}
      <motion.div
        initial={reduceMotion ? false : { opacity: 0, y: -10 }}
        animate={{ opacity: 1, y: 0 }}
        transition={{ duration: 0.45 }}
      >
        <Stack
          direction={{ xs: 'column', md: 'row' }}
          justifyContent="space-between"
          alignItems={{ xs: 'flex-start', md: 'center' }}
          gap={2}
          sx={{ mb: 3.5 }}
        >
          <Box>
            <Stack direction="row" alignItems="center" gap={1.25} sx={{ mb: 0.5 }}>
              <Typography variant="h4">Security workspace</Typography>
              <EngineBadge health={health.data} offline={offline} />
            </Stack>
            <Typography sx={{ color: INK.secondary, fontSize: 14.5, maxWidth: 680 }}>
              Taint analysis over the parse tree. Every finding carries the source where untrusted
              input entered, the sink it reached, and each step in between.
            </Typography>
          </Box>
          <Stack direction="row" gap={1}>
            <Tooltip title="Refresh now">
              <IconButton
                onClick={() => {
                  void stats.refetch()
                  void history.refetch()
                  void health.refetch()
                }}
                sx={{ border: `1px solid ${CHROME.border}`, width: 40, height: 40 }}
              >
                <RefreshOutlined sx={{ fontSize: 19 }} />
              </IconButton>
            </Tooltip>
            <Button component={RouterLink} to="/scan" variant="contained" startIcon={<PlayArrow />} size="large">
              New scan
            </Button>
          </Stack>
        </Stack>
      </motion.div>

      {offline && (
        <Box
          sx={{
            mb: 3,
            p: 2,
            borderRadius: 2,
            bgcolor: `${STATUS.critical}1a`,
            border: `1px solid ${STATUS.critical}59`,
          }}
        >
          <Typography sx={{ fontSize: 13.5, color: INK.primary, fontWeight: 600 }}>
            API unreachable
          </Typography>
          <Typography sx={{ fontSize: 13, color: INK.secondary, mt: 0.25 }}>
            Figures below fall back to this browser session. Start the API, or set its URL in Settings.
          </Typography>
        </Box>
      )}

      {/* ---------------- stat tiles ---------------- */}
      <Grid container spacing={2} sx={{ mb: 2 }}>
        <StatTile
          label="Open findings"
          value={findings.length}
          hint={
            // A file that did not parse was not analysed. Reporting the skip
            // next to the total is the difference between "nothing found"
            // and "nothing looked at".
            (stats.data?.scans_not_parsed ?? 0) > 0
              ? `${stats.data?.total_scans ?? 0} scans · ${stats.data?.scans_not_parsed} not parsed`
              : `${stats.data?.total_scans ?? 0} scans recorded`
          }
          icon={<ShieldOutlined />}
          delay={0}
        />
        <StatTile
          label="Critical & high"
          value={urgent}
          hint={urgent ? 'Highest two tiers' : 'None at either tier'}
          icon={<BoltOutlined />}
          accent={urgent ? STATUS.critical : STATUS.good}
          delay={0.06}
        />
        <StatTile
          label="Lines analysed"
          value={stats.data?.lines_scanned ?? 0}
          hint={(health.data?.languages ?? []).join(' · ') || 'no engine'}
          icon={<CodeOutlined />}
          delay={0.12}
        />
        <StatTile
          label="Mean scan time"
          value={Math.round(stats.data?.mean_scan_time_ms ?? 0)}
          unit="ms"
          hint="Per file, end to end"
          icon={<SpeedOutlined />}
          delay={0.18}
        />
      </Grid>

      {/* ---------------- charts ---------------- */}
      <Grid container spacing={2} sx={{ mb: 2 }}>
        <Grid item xs={12} md={4}>
          <Refetching active={stats.isFetching && !stats.isLoading}>
            <SeverityChart counts={severityCounts} delay={0.06} />
          </Refetching>
        </Grid>
        <Grid item xs={12} md={4}>
          <Refetching active={stats.isFetching && !stats.isLoading}>
            <CweChart byCwe={cweCounts} delay={0.12} />
          </Refetching>
        </Grid>
        <Grid item xs={12} md={4}>
          <Refetching active={history.isFetching && !history.isLoading}>
            <TrendChart points={trend} delay={0.18} />
          </Refetching>
        </Grid>
      </Grid>

      {/* ---------------- findings ---------------- */}
      <VizCard delay={0.24}>
        {/* One filter row, above everything it scopes. */}
        <Stack
          direction={{ xs: 'column', sm: 'row' }}
          gap={1.5}
          alignItems={{ sm: 'center' }}
          justifyContent="space-between"
          sx={{ mb: 2.5 }}
        >
          <Box>
            <Typography sx={{ fontSize: 15.5, fontWeight: 700 }}>Analysed flows</Typography>
            <Typography sx={{ fontSize: 12.5, color: INK.muted, mt: 0.25 }}>
              {/*
                This read `history.data.scans.length`, which is the page size
                of a `limit=12` request -- so it claimed "12 recorded scans"
                directly below a header reading "24 scans recorded". A count
                here has to come from the aggregate, never from the length of
                a list that was deliberately truncated.
              */}
              {filtered.length === findings.length
                ? `${findings.length} open${
                    repeats > 0 ? `, seen ${open.data?.occurrences} times across ` : ' across '
                  }${stats.data?.total_scans ?? 0} scans`
                : `${filtered.length} of ${findings.length} findings match`}
            </Typography>
          </Box>
          <Stack direction="row" gap={1.25}>
            <TextField
              placeholder="Search findings"
              value={search}
              onChange={(event) => setSearch(event.target.value)}
              sx={{ minWidth: 210 }}
              InputProps={{
                startAdornment: (
                  <InputAdornment position="start">
                    <SearchOutlined sx={{ fontSize: 18, color: INK.muted }} />
                  </InputAdornment>
                ),
              }}
            />
            <Select
              value={severityFilter}
              onChange={(event) => setSeverityFilter(event.target.value)}
              size="small"
              sx={{ minWidth: 150 }}
              aria-label="Filter by severity"
            >
              <MenuItem value="all">All severities</MenuItem>
              {SEVERITY_ORDER.map((name) => (
                <MenuItem key={name} value={name} sx={{ textTransform: 'capitalize' }}>
                  {name}
                </MenuItem>
              ))}
            </Select>
          </Stack>
        </Stack>

        {!findings.length ? (
          <Stack alignItems="center" sx={{ py: 6 }}>
            <AccountTreeOutlined sx={{ fontSize: 40, color: INK.muted, mb: 1.5 }} />
            <Typography sx={{ fontWeight: 600, mb: 0.5 }}>No analysed flows yet</Typography>
            <Typography sx={{ color: INK.muted, fontSize: 13.5, mb: 2.5, textAlign: 'center', maxWidth: 420 }}>
              Run a scan and each finding will appear here with its full source-to-sink path.
            </Typography>
            <Button component={RouterLink} to="/scan" variant="contained" startIcon={<PlayArrow />}>
              Scan code
            </Button>
          </Stack>
        ) : !filtered.length ? (
          <Typography sx={{ color: INK.muted, fontSize: 13.5, py: 4, textAlign: 'center' }}>
            No findings match the active filters.
          </Typography>
        ) : (
          <Stack gap={1.25}>
            {filtered.map((finding, index) => (
              <FindingRow
                key={rowKey(finding)}
                finding={finding}
                index={index}
                open={expanded === rowKey(finding)}
                onToggle={() =>
                  setExpanded(expanded === rowKey(finding) ? null : rowKey(finding))
                }
              />
            ))}
          </Stack>
        )}
      </VizCard>

      {Object.keys(languageCounts).length > 0 && (
        <Box sx={{ mt: 2 }}>
          <VizCard title="Languages scanned" delay={0.3}>
            <LanguageBar byLanguage={languageCounts} />
          </VizCard>
        </Box>
      )}
    </Box>
  )
}

/* ------------------------------------------------------------------ */

function StatTile({
  label,
  value,
  hint,
  unit,
  icon,
  accent = SERIES_ONE,
  delay = 0,
}: {
  label: string
  value: number
  hint?: string
  unit?: string
  icon: React.ReactNode
  accent?: string
  delay?: number
}) {
  return (
    <Grid item xs={12} sm={6} lg={3}>
      <VizCard delay={delay}>
        <Stack direction="row" justifyContent="space-between" alignItems="flex-start" gap={1}>
          <Box sx={{ minWidth: 0 }}>
            <Typography
              sx={{ fontSize: 12.5, fontWeight: 700, letterSpacing: 0.6, textTransform: 'uppercase', color: INK.muted }}
            >
              {label}
            </Typography>
            {/* Proportional figures: tabular-nums reads loose at this size. */}
            <Typography sx={{ fontSize: 34, fontWeight: 700, lineHeight: 1.15, mt: 0.75 }}>
              <CountUp value={value} />
              {unit && <span style={{ fontSize: 16, color: INK.muted, marginLeft: 4 }}>{unit}</span>}
            </Typography>
            {hint && (
              <Typography sx={{ fontSize: 12.5, color: INK.muted, mt: 0.5, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                {hint}
              </Typography>
            )}
          </Box>
          <Box
            sx={{
              flexShrink: 0,
              width: 38,
              height: 38,
              borderRadius: 2,
              display: 'grid',
              placeItems: 'center',
              bgcolor: `${accent}1f`,
              color: accent,
              '& svg': { fontSize: 20 },
            }}
          >
            {icon}
          </Box>
        </Stack>
      </VizCard>
    </Grid>
  )
}

function EngineBadge({ health, offline }: { health?: Health; offline: boolean }) {
  const color = offline ? STATUS.critical : STATUS.good
  const text = offline ? 'offline' : (health?.engine ?? 'connecting')
  return (
    <Stack
      direction="row"
      alignItems="center"
      gap={0.75}
      sx={{
        px: 1.1,
        py: 0.45,
        borderRadius: 999,
        bgcolor: `${color}1a`,
        border: `1px solid ${color}4d`,
      }}
    >
      <Box
        sx={{
          width: 7,
          height: 7,
          borderRadius: '50%',
          bgcolor: color,
          boxShadow: `0 0 0 3px ${color}26`,
          animation: offline ? 'none' : 'pulse 2s ease-in-out infinite',
          '@keyframes pulse': { '50%': { opacity: 0.35 } },
        }}
      />
      <Typography sx={{ fontSize: 11.5, fontWeight: 700, color, letterSpacing: 0.4 }}>{text}</Typography>
    </Stack>
  )
}

function FindingRow({
  finding,
  index,
  open,
  onToggle,
}: {
  finding: Finding
  index: number
  open: boolean
  onToggle: () => void
}) {
  const reduceMotion = useReducedMotion()
  return (
    <motion.div
      initial={reduceMotion ? false : { opacity: 0, y: 8 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.3, delay: Math.min(index * 0.04, 0.3) }}
    >
      <Box
        sx={{
          borderRadius: 2.5,
          border: `1px solid ${open ? 'rgba(255,255,255,0.18)' : CHROME.border}`,
          bgcolor: open ? 'rgba(255,255,255,0.03)' : 'transparent',
          transition: 'border-color .2s ease, background-color .2s ease',
          '&:hover': { borderColor: 'rgba(255,255,255,0.16)' },
        }}
      >
        <Stack
          direction="row"
          alignItems="center"
          gap={1.5}
          onClick={onToggle}
          role="button"
          tabIndex={0}
          aria-expanded={open}
          onKeyDown={(event) => {
            if (event.key === 'Enter' || event.key === ' ') {
              event.preventDefault()
              onToggle()
            }
          }}
          sx={{ p: 1.75, cursor: 'pointer', minHeight: 44 }}
        >
          <Box sx={{ flex: 1, minWidth: 0 }}>
            <Stack direction="row" alignItems="center" gap={1} flexWrap="wrap" sx={{ mb: 0.5 }}>
              <Typography sx={{ fontWeight: 700, fontSize: 14.5 }}>{finding.title}</Typography>
              <SeverityChip severity={finding.severity} />
              {finding.cwe_id && (
                <Typography
                  sx={{
                    fontSize: 11.5,
                    px: 0.75,
                    py: 0.2,
                    borderRadius: 0.75,
                    border: `1px solid ${CHROME.border}`,
                    color: INK.secondary,
                  }}
                >
                  {finding.cwe_id}
                </Typography>
              )}
              {(finding.occurrences ?? 1) > 1 && (
                <Tooltip title="The same issue, at the same line, in more than one scan. One row, with the count.">
                  <Typography sx={{ fontSize: 11.5, color: INK.muted }}>
                    seen {finding.occurrences}x
                  </Typography>
                </Tooltip>
              )}
              {finding.confidence < 0.7 && (
                <Tooltip title="The flow starts outside this file, so attacker reachability is unconfirmed">
                  <Typography sx={{ fontSize: 11.5, color: STATUS.warning, fontWeight: 600 }}>
                    unconfirmed source
                  </Typography>
                </Tooltip>
              )}
            </Stack>
            {/*
              Without this, two findings of the same shape in different files
              rendered as identical rows -- the description names lines but
              never the file it is in.
            */}
            {finding.file_path && (
              <Typography
                sx={{
                  fontFamily: MONO_STACK,
                  fontSize: 11.5,
                  color: INK.muted,
                  mb: 0.5,
                }}
              >
                {finding.line_number
                  ? `${finding.file_path}:${finding.line_number}`
                  : finding.file_path}
              </Typography>
            )}
            <Typography sx={{ fontSize: 13, color: INK.secondary, mb: 0.75 }}>{finding.description}</Typography>
            {finding.flow && <FlowSummary steps={finding.flow} />}
          </Box>
          <IconButton
            size="small"
            aria-label={open ? 'Collapse flow' : 'Expand flow'}
            sx={{
              color: INK.muted,
              transform: open ? 'rotate(180deg)' : 'none',
              transition: 'transform .25s ease',
            }}
          >
            <ExpandMore />
          </IconButton>
        </Stack>

        <Collapse in={open} unmountOnExit>
          <Divider sx={{ borderColor: CHROME.border }} />
          <Box sx={{ p: 2.25 }}>
            <Grid container spacing={3}>
              <Grid item xs={12} md={7}>
                <Typography
                  sx={{ fontSize: 12, fontWeight: 700, letterSpacing: 0.6, textTransform: 'uppercase', color: INK.muted, mb: 1.5 }}
                >
                  Source to sink
                </Typography>
                <TaintFlow steps={finding.flow ?? []} file={finding.file_path ?? null} />
              </Grid>
              <Grid item xs={12} md={5}>
                {finding.invariant && (
                  <Box sx={{ mb: 2.5 }}>
                    <Typography
                      sx={{ fontSize: 12, fontWeight: 700, letterSpacing: 0.6, textTransform: 'uppercase', color: INK.muted, mb: 0.75 }}
                    >
                      Security invariant
                    </Typography>
                    <Typography sx={{ fontSize: 13, color: INK.secondary }}>{finding.invariant}</Typography>
                  </Box>
                )}
                {finding.remediation && (
                  <Box>
                    <Typography
                      sx={{ fontSize: 12, fontWeight: 700, letterSpacing: 0.6, textTransform: 'uppercase', color: INK.muted, mb: 0.75 }}
                    >
                      How to close it
                    </Typography>
                    <Box
                      component="pre"
                      sx={{
                        m: 0,
                        p: 1.5,
                        borderRadius: 1.5,
                        bgcolor: SURFACE.plane,
                        border: `1px solid ${CHROME.border}`,
                        fontFamily: 'ui-monospace, SFMono-Regular, Menlo, Consolas, monospace',
                        fontSize: 12,
                        color: INK.secondary,
                        whiteSpace: 'pre-wrap',
                        overflowX: 'auto',
                      }}
                    >
                      {finding.remediation}
                    </Box>
                  </Box>
                )}
              </Grid>
            </Grid>
          </Box>
        </Collapse>
      </Box>
    </motion.div>
  )
}

function countBy<T>(rows: T[], key: (row: T) => string): Record<string, number> {
  return rows.reduce<Record<string, number>>((acc, row) => {
    const name = key(row)
    acc[name] = (acc[name] ?? 0) + 1
    return acc
  }, {})
}
