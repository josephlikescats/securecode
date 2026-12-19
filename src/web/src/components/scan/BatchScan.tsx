import { useCallback, useMemo, useRef, useState } from 'react'
import {
  Alert,
  Box,
  Button,
  Chip,
  Collapse,
  IconButton,
  LinearProgress,
  Stack,
  Typography,
} from '@mui/material'
import CheckCircleRoundedIcon from '@mui/icons-material/CheckCircleRounded'
import ErrorOutlineRoundedIcon from '@mui/icons-material/ErrorOutlineRounded'
import ExpandMoreRoundedIcon from '@mui/icons-material/ExpandMoreRounded'
import FolderRoundedIcon from '@mui/icons-material/FolderRounded'
import ReportProblemRoundedIcon from '@mui/icons-material/ReportProblemRounded'
import StopRoundedIcon from '@mui/icons-material/StopRounded'
import UploadFileRoundedIcon from '@mui/icons-material/UploadFileRounded'
import { AnimatePresence, motion } from 'framer-motion'

import axios from '../../api/client'
import FindingCard from '../findings/FindingCard'
import type { FindingLike } from '../findings/FindingCard'
import { itemVariants, listVariants } from '../../design/motion'
import { ACCENT, LINE, MONO_STACK, RADIUS, SURFACE } from '../../design/tokens'

/**
 * Batch scanning: drop a folder or a set of files and watch them go through.
 *
 * Deliberately scanned one file at a time rather than in a single batch
 * request. A batch call can only show an indeterminate spinner, because the
 * browser learns nothing until the whole thing returns. Scanning serially
 * costs a little throughput and buys a real progress bar, a result that
 * appears the moment each file finishes, and a failure that is attributable
 * to the file that caused it.
 *
 * Nothing is uploaded anywhere but your own API: each file is read in the
 * browser and posted to /api/v1/scan as text.
 */

const EXTENSIONS = ['.py', '.js', '.jsx', '.ts', '.tsx']
const LANGUAGE_BY_EXTENSION: Record<string, string> = {
  '.py': 'python',
  '.js': 'javascript',
  '.jsx': 'tsx',
  '.ts': 'typescript',
  '.tsx': 'tsx',
}

/** A guard, not a limit of the analyser: it stops a stray node_modules drop. */
const MAX_FILES = 300
const MAX_BYTES = 1_500_000

/** Directories that are never worth scanning and would swamp the results. */
const SKIP_DIRECTORIES = new Set([
  'node_modules', '.git', '__pycache__', 'venv', '.venv', 'dist', 'build',
  '.next', 'coverage', 'site-packages', '.pytest_cache', 'vendor',
])

type Status = 'pending' | 'scanning' | 'clean' | 'findings' | 'failed' | 'skipped'

interface Row {
  path: string
  file: File
  status: Status
  findings: FindingLike[]
  error?: string
  lines?: number
  ms?: number
}

function extensionOf(name: string): string {
  const dot = name.lastIndexOf('.')
  return dot === -1 ? '' : name.slice(dot).toLowerCase()
}

/** Walk a dropped directory entry, depth-first, collecting source files. */
async function walkEntry(entry: any, prefix: string, out: { path: string; file: File }[]): Promise<void> {
  if (out.length >= MAX_FILES) return
  if (entry.isFile) {
    const file: File = await new Promise((resolve, reject) => entry.file(resolve, reject))
    if (EXTENSIONS.includes(extensionOf(file.name))) {
      out.push({ path: `${prefix}${file.name}`, file })
    }
    return
  }
  if (entry.isDirectory) {
    if (SKIP_DIRECTORIES.has(entry.name)) return
    const reader = entry.createReader()
    // readEntries returns at most 100 per call, so it must be drained.
    for (;;) {
      const batch: any[] = await new Promise((resolve, reject) =>
        reader.readEntries(resolve, reject))
      if (!batch.length) break
      for (const child of batch) {
        await walkEntry(child, `${prefix}${entry.name}/`, out)
      }
    }
  }
}

async function collectFromDrop(transfer: DataTransfer): Promise<{ path: string; file: File }[]> {
  const out: { path: string; file: File }[] = []
  const items = Array.from(transfer.items || [])
  const entries = items
    .map(item => (typeof (item as any).webkitGetAsEntry === 'function'
      ? (item as any).webkitGetAsEntry() : null))
    .filter(Boolean)

  if (entries.length) {
    for (const entry of entries) await walkEntry(entry, '', out)
    if (out.length) return out.slice(0, MAX_FILES)
  }

  // Browsers without the entries API, and plain multi-file drops.
  for (const file of Array.from(transfer.files || [])) {
    if (EXTENSIONS.includes(extensionOf(file.name))) out.push({ path: file.name, file })
  }
  return out.slice(0, MAX_FILES)
}

const STATUS_STYLE: Record<Status, { label: string; colour: string; icon: JSX.Element | null }> = {
  pending: { label: 'queued', colour: 'var(--ink-faint)', icon: null },
  scanning: { label: 'scanning', colour: ACCENT.primary, icon: null },
  clean: { label: 'clean', colour: '#0ca30c', icon: <CheckCircleRoundedIcon sx={{ fontSize: 15 }} /> },
  findings: { label: 'findings', colour: '#d03b3b', icon: <ReportProblemRoundedIcon sx={{ fontSize: 15 }} /> },
  failed: { label: 'not analysed', colour: '#fab219', icon: <ErrorOutlineRoundedIcon sx={{ fontSize: 15 }} /> },
  skipped: { label: 'skipped', colour: 'var(--ink-faint)', icon: null },
}

export default function BatchScan() {
  const [rows, setRows] = useState<Row[]>([])
  const [running, setRunning] = useState(false)
  const [done, setDone] = useState(0)
  const [dragging, setDragging] = useState(false)
  const [notice, setNotice] = useState<string | null>(null)
  const [open, setOpen] = useState<string | null>(null)
  const cancelled = useRef(false)
  const inputRef = useRef<HTMLInputElement>(null)

  const summary = useMemo(() => ({
    total: rows.length,
    clean: rows.filter(r => r.status === 'clean').length,
    findings: rows.filter(r => r.status === 'findings').length,
    failed: rows.filter(r => r.status === 'failed').length,
    issues: rows.reduce((n, r) => n + r.findings.length, 0),
  }), [rows])

  const accept = useCallback((collected: { path: string; file: File }[]) => {
    if (!collected.length) {
      setNotice('Nothing to scan there. Looking for .py, .js, .jsx, .ts and .tsx files.')
      return
    }
    setNotice(
      collected.length >= MAX_FILES
        ? `Taking the first ${MAX_FILES} source files. Vendored folders such as node_modules are skipped automatically.`
        : null,
    )
    setRows(collected.map(({ path, file }) => ({ path, file, status: 'pending', findings: [] })))
    setDone(0)
    setOpen(null)
  }, [])

  const scanAll = useCallback(async () => {
    cancelled.current = false
    setRunning(true)
    setDone(0)

    for (let index = 0; index < rows.length; index += 1) {
      if (cancelled.current) break
      const row = rows[index]

      if (row.file.size > MAX_BYTES) {
        setRows(current => current.map((r, i) => i === index
          ? { ...r, status: 'skipped', error: `${Math.round(row.file.size / 1024)} KB exceeds the single-file limit` }
          : r))
        setDone(n => n + 1)
        continue
      }

      setRows(current => current.map((r, i) => (i === index ? { ...r, status: 'scanning' } : r)))

      try {
        const code = await row.file.text()
        const { data } = await axios.post('/api/v1/scan', {
          code,
          language: LANGUAGE_BY_EXTENSION[extensionOf(row.file.name)] ?? 'python',
          file_path: row.path,
        })
        const findings: FindingLike[] = data.findings ?? []
        setRows(current => current.map((r, i) => (i === index
          ? {
              ...r,
              // parse_ok false is "could not be analysed", which is not the
              // same as clean and must never be shown as a pass.
              status: data.parse_ok === false ? 'failed' : findings.length ? 'findings' : 'clean',
              findings,
              error: data.error ?? undefined,
              lines: data.lines_scanned,
              ms: data.scan_time_ms,
            }
          : r)))
      } catch (requestError: any) {
        setRows(current => current.map((r, i) => (i === index
          ? {
              ...r,
              status: 'failed',
              error: requestError?.response?.data?.detail ?? 'The API could not be reached.',
            }
          : r)))
      }
      setDone(n => n + 1)
    }
    setRunning(false)
  }, [rows])

  const progress = rows.length ? (done / rows.length) * 100 : 0

  return (
    <Box>
      {/* ---------------- drop target ---------------- */}
      <Box
        onDragOver={e => { e.preventDefault(); setDragging(true) }}
        onDragLeave={() => setDragging(false)}
        onDrop={async e => {
          e.preventDefault()
          setDragging(false)
          accept(await collectFromDrop(e.dataTransfer))
        }}
        onClick={() => inputRef.current?.click()}
        sx={{
          p: 6,
          textAlign: 'center',
          cursor: 'pointer',
          borderRadius: `${RADIUS.xl}px`,
          border: `1.5px dashed ${dragging ? ACCENT.primary : LINE.strong}`,
          backgroundColor: dragging ? 'rgba(99,102,241,.06)' : 'transparent',
          transition: 'border-color .2s, background-color .2s',
          '&:hover': { borderColor: ACCENT.primary },
        }}
      >
        <input
          ref={inputRef}
          type="file"
          hidden
          multiple
          // Lets the picker take a whole project folder, matching a folder drop.
          {...({ webkitdirectory: '', directory: '' } as any)}
          onChange={async e => {
            const picked = Array.from(e.target.files ?? [])
              .filter(f => EXTENSIONS.includes(extensionOf(f.name)))
              .map(f => ({ path: (f as any).webkitRelativePath || f.name, file: f }))
            accept(picked)
            e.target.value = ''
          }}
        />
        <FolderRoundedIcon sx={{ fontSize: 36, color: 'text.disabled', mb: 1.5 }} />
        <Typography sx={{ fontWeight: 640, mb: 0.5 }}>
          Drop a project folder here, or a set of files
        </Typography>
        <Typography variant="body2" sx={{ color: 'text.disabled' }}>
          .py · .js · .jsx · .ts · .tsx — read in your browser, one request per file.
          node_modules, .git and other vendored folders are skipped.
        </Typography>
      </Box>

      {notice && <Alert severity="info" sx={{ mt: 2 }} onClose={() => setNotice(null)}>{notice}</Alert>}

      {/* ---------------- controls and progress ---------------- */}
      {rows.length > 0 && (
        <Box sx={{ mt: 2.5 }}>
          <Stack direction="row" gap={1.5} alignItems="center" flexWrap="wrap" sx={{ mb: 1.5 }}>
            <Button
              variant="contained"
              onClick={scanAll}
              disabled={running}
              startIcon={<UploadFileRoundedIcon />}
            >
              {running ? 'Scanning…' : `Scan ${rows.length} file${rows.length === 1 ? '' : 's'}`}
            </Button>
            {running && (
              <Button
                color="inherit"
                startIcon={<StopRoundedIcon />}
                onClick={() => { cancelled.current = true }}
              >
                Stop
              </Button>
            )}
            {!running && (
              <Button color="inherit" onClick={() => { setRows([]); setDone(0); setNotice(null) }}>
                Clear
              </Button>
            )}
            <Typography
              variant="body2"
              sx={{ ml: 'auto', fontFamily: MONO_STACK, color: 'text.disabled' }}
            >
              {done} / {rows.length}
            </Typography>
          </Stack>

          <LinearProgress
            variant={running || done ? 'determinate' : 'indeterminate'}
            value={progress}
            sx={{ borderRadius: 99, height: 6 }}
          />

          {/* Counts appear as soon as the first file lands, so a long scan is
              readable while it runs rather than only at the end. */}
          {done > 0 && (
            <Stack direction="row" gap={1} flexWrap="wrap" sx={{ mt: 2 }}>
              <Chip size="small" label={`${summary.total} files`} />
              <Chip size="small" label={`${summary.clean} clean`} sx={{ color: '#0ca30c' }} />
              <Chip
                size="small"
                label={`${summary.findings} with findings`}
                sx={{ color: summary.findings ? '#d03b3b' : undefined }}
              />
              {summary.failed > 0 && (
                <Chip size="small" label={`${summary.failed} not analysed`} sx={{ color: '#fab219' }} />
              )}
              <Chip size="small" label={`${summary.issues} findings total`} variant="outlined" />
            </Stack>
          )}
        </Box>
      )}

      {/* ---------------- per-file results ---------------- */}
      <motion.div variants={listVariants} initial="initial" animate="animate">
        <AnimatePresence initial={false}>
          {rows.map(row => {
            const style = STATUS_STYLE[row.status]
            const expandable = row.findings.length > 0 || Boolean(row.error)
            const isOpen = open === row.path
            return (
              <motion.div key={row.path} variants={itemVariants} layout>
                <Box
                  sx={{
                    mt: 1,
                    borderRadius: `${RADIUS.md}px`,
                    border: `1px solid ${LINE.base}`,
                    backgroundColor: SURFACE.card,
                    overflow: 'hidden',
                  }}
                >
                  <Stack
                    direction="row"
                    alignItems="center"
                    gap={1.5}
                    onClick={() => expandable && setOpen(isOpen ? null : row.path)}
                    sx={{
                      px: 2,
                      py: 1.25,
                      cursor: expandable ? 'pointer' : 'default',
                      minHeight: 44,
                    }}
                  >
                    <Box sx={{ color: style.colour, display: 'flex', width: 16 }}>{style.icon}</Box>
                    <Typography
                      sx={{
                        fontFamily: MONO_STACK,
                        fontSize: 13,
                        overflow: 'hidden',
                        textOverflow: 'ellipsis',
                        whiteSpace: 'nowrap',
                        flex: 1,
                        minWidth: 0,
                      }}
                    >
                      {row.path}
                    </Typography>

                    {row.status === 'scanning' && (
                      <Box sx={{ width: 64 }}><LinearProgress sx={{ borderRadius: 99, height: 3 }} /></Box>
                    )}

                    {row.findings.length > 0 && (
                      <Chip
                        size="small"
                        label={`${row.findings.length}`}
                        sx={{ backgroundColor: 'rgba(208,40,58,.16)', color: '#d03b3b', fontWeight: 650 }}
                      />
                    )}
                    <Typography
                      variant="caption"
                      sx={{ fontFamily: MONO_STACK, color: style.colour, minWidth: 92, textAlign: 'right' }}
                    >
                      {style.label}
                    </Typography>
                    {expandable && (
                      <IconButton
                        size="small"
                        aria-label={isOpen ? 'Collapse' : 'Expand'}
                        sx={{ transform: isOpen ? 'rotate(180deg)' : 'none', transition: 'transform .2s' }}
                      >
                        <ExpandMoreRoundedIcon sx={{ fontSize: 18 }} />
                      </IconButton>
                    )}
                  </Stack>

                  <Collapse in={isOpen} unmountOnExit>
                    <Box sx={{ px: 2, pb: 2, pt: 0.5, borderTop: `1px solid ${LINE.base}` }}>
                      {row.error && (
                        <Alert severity="warning" sx={{ mb: row.findings.length ? 1.5 : 0, mt: 1.5 }}>
                          {row.error}
                          <Typography variant="caption" sx={{ display: 'block', mt: 0.5, opacity: 0.85 }}>
                            A file that could not be analysed is not a file that passed.
                          </Typography>
                        </Alert>
                      )}
                      <Stack gap={1.25} sx={{ mt: 1.5 }}>
                        {row.findings.map(finding => (
                          <FindingCard key={finding.id} finding={finding} />
                        ))}
                      </Stack>
                    </Box>
                  </Collapse>
                </Box>
              </motion.div>
            )
          })}
        </AnimatePresence>
      </motion.div>

      {done > 0 && !running && summary.findings === 0 && summary.failed === 0 && (
        <Alert severity="success" sx={{ mt: 2 }}>
          No findings in {summary.total} file{summary.total === 1 ? '' : 's'}. That means no flow
          matching the rule catalogue was found — bounded analyser evidence, not proof the code is
          safe.
        </Alert>
      )}
    </Box>
  )
}
