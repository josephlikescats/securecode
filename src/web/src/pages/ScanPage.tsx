import { useCallback, useMemo, useRef, useState } from 'react'
import {
  Alert,
  AlertTitle,
  Box,
  Button,
  Chip,
  CircularProgress,
  FormControl,
  InputLabel,
  LinearProgress,
  MenuItem,
  Select,
  Stack,
  TextField,
  Typography,
} from '@mui/material'
import CodeRoundedIcon from '@mui/icons-material/CodeRounded'
import UploadFileRoundedIcon from '@mui/icons-material/UploadFileRounded'
import GitHubIcon from '@mui/icons-material/GitHub'
import PlayArrowRoundedIcon from '@mui/icons-material/PlayArrowRounded'
import WarningAmberRoundedIcon from '@mui/icons-material/WarningAmberRounded'
import { AnimatePresence, motion } from 'framer-motion'

import axios from '../api/client'
import FindingCard from '../components/findings/FindingCard'
import type { FindingLike, FixLike } from '../components/findings/FindingCard'
import { itemVariants, listVariants, pageVariants } from '../design/motion'
import { ACCENT, LINE, MONO_STACK, RADIUS, TYPE, WASH } from '../design/tokens'

/**
 * The scan page.
 *
 * Rebuilt because the previous version put three different workflows behind a
 * strip of small tabs, gave the editor about a third of the viewport, and then
 * printed results as a flat list underneath. Everything was reachable and
 * nothing had room.
 *
 * Now: the mode is a row of three targets that state what each one does, the
 * editor gets the full column width, and results are collapsed cards carrying
 * the taint path and the generated fix. Fixes are fetched alongside the scan,
 * so a finding and its remediation arrive together rather than behind another
 * click on another screen.
 */

type Mode = 'paste' | 'upload' | 'github'

const LANGUAGES = [
  { value: 'python', label: 'Python' },
  { value: 'javascript', label: 'JavaScript' },
  { value: 'typescript', label: 'TypeScript' },
  { value: 'tsx', label: 'TSX / React' },
]

const SAMPLE = `from flask import request
import sqlite3

@app.route("/user")
def get_user():
    uid = request.args.get("id")
    conn = sqlite3.connect("app.db")
    return conn.cursor().execute("SELECT * FROM users WHERE id=" + uid)
`

const MODES: { id: Mode; icon: typeof CodeRoundedIcon; label: string; hint: string }[] = [
  { id: 'paste', icon: CodeRoundedIcon, label: 'Paste code', hint: 'A snippet or a whole file' },
  { id: 'upload', icon: UploadFileRoundedIcon, label: 'Upload a file', hint: 'Read locally, sent once' },
  { id: 'github', icon: GitHubIcon, label: 'GitHub repository', hint: 'Public repo, analysis only' },
]

interface ScanResult {
  scan_id?: string
  file_path?: string | null
  language?: string | null
  findings: FindingLike[]
  lines_scanned?: number
  scan_time_ms?: number
  /** False when the file did not parse. Zero findings then means nothing was looked at. */
  parse_ok?: boolean
  error?: string | null
  suppressed?: number
}

export default function ScanPage() {
  const [mode, setMode] = useState<Mode>('paste')
  const [code, setCode] = useState(SAMPLE)
  const [language, setLanguage] = useState('python')
  const [filePath, setFilePath] = useState('app.py')
  const [owner, setOwner] = useState('')
  const [repo, setRepo] = useState('')

  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [result, setResult] = useState<ScanResult | null>(null)
  const [fixes, setFixes] = useState<Record<string, FixLike>>({})
  const [repoSummary, setRepoSummary] = useState<string | null>(null)
  const fileInput = useRef<HTMLInputElement>(null)

  const reset = () => {
    setError(null)
    setResult(null)
    setFixes({})
    setRepoSummary(null)
  }

  /** Fetch generated fixes for a scan's findings, keyed by finding id. */
  const loadFixes = useCallback(
    async (source: string, path: string, lang: string) => {
      try {
        const response = await axios.post('/api/v1/fix/suggest', {
          code: source,
          language: lang,
          file_path: path,
        })
        const map: Record<string, FixLike> = {}
        for (const suggestion of response.data.suggestions ?? []) {
          map[suggestion.vulnerability_id] = suggestion as FixLike
        }
        setFixes(map)
      } catch {
        // A scan is still useful without fixes; failing to fetch them must
        // not discard the findings the user already has.
        setFixes({})
      }
    },
    [],
  )

  const scanCode = async (source: string, path: string, lang: string) => {
    reset()
    setBusy(true)
    try {
      const response = await axios.post('/api/v1/scan', {
        code: source,
        language: lang,
        file_path: path,
      })
      setResult(response.data)
      sessionStorage.setItem('securecode.latestScan', JSON.stringify(response.data))
      await loadFixes(source, path, lang)
    } catch (exc: any) {
      setError(
        exc?.response?.data?.detail ??
          'Could not reach the scanner API. Check the API URL in settings.',
      )
    } finally {
      setBusy(false)
    }
  }

  const onUpload = async (file: File) => {
    const text = await file.text()
    const guessed =
      file.name.endsWith('.py') ? 'python'
      : file.name.endsWith('.tsx') ? 'tsx'
      : file.name.endsWith('.ts') ? 'typescript'
      : 'javascript'
    setCode(text)
    setFilePath(file.name)
    setLanguage(guessed)
    await scanCode(text, file.name, guessed)
  }

  const scanRepo = async () => {
    reset()
    setBusy(true)
    try {
      const response = await axios.post('/api/v1/scan/github', {
        owner: owner.trim(),
        repo: repo.trim(),
      })
      const data = response.data
      const flattened: FindingLike[] = []
      for (const file of data.findings_by_file ?? []) {
        for (const finding of file.findings ?? []) {
          flattened.push({ ...finding, file_path: file.path, language: file.language })
        }
      }
      setResult({ findings: flattened, file_path: `${data.owner}/${data.repo}` })
      setRepoSummary(
        `${data.files_scanned} files scanned · ${data.total_lines?.toLocaleString?.() ?? 0} lines · ` +
          `${data.total_findings} findings · ${Math.round(data.scan_time_ms ?? 0)}ms`,
      )
    } catch (exc: any) {
      setError(
        exc?.response?.data?.detail ??
          'Repository scan failed. Public repositories only; unauthenticated requests are rate limited.',
      )
    } finally {
      setBusy(false)
    }
  }

  const findings = result?.findings ?? []
  /** Parsing failed, so the scan examined nothing. Never a clean result. */
  const notAnalysed = result?.parse_ok === false

  const counts = useMemo(() => {
    const out: Record<string, number> = {}
    for (const finding of findings) out[finding.severity] = (out[finding.severity] ?? 0) + 1
    return out
  }, [findings])

  return (
    <motion.div initial="initial" animate="animate" variants={pageVariants}>
      <Box sx={{ maxWidth: 1080 }}>
        <Typography variant="h1" sx={{ mb: 1 }}>
          Scan code
        </Typography>
        <Typography sx={{ color: 'text.secondary', mb: 4, maxWidth: 640 }}>
          Nothing is installed and nothing is executed. The analyser parses the source
          and follows untrusted values to the places they are used.
        </Typography>

        {/* ---------------------------------------------------- mode */}
        <Box
          sx={{
            display: 'grid',
            gap: 1.5,
            gridTemplateColumns: { xs: '1fr', sm: 'repeat(3, 1fr)' },
            mb: 3.5,
          }}
        >
          {MODES.map(item => {
            const Icon = item.icon
            const active = mode === item.id
            return (
              <Box
                key={item.id}
                role="button"
                tabIndex={0}
                onClick={() => { setMode(item.id); reset() }}
                onKeyDown={e => { if (e.key === 'Enter') { setMode(item.id); reset() } }}
                sx={{
                  p: 2,
                  cursor: 'pointer',
                  borderRadius: `${RADIUS.lg}px`,
                  border: `1px solid ${active ? ACCENT.primary : LINE.base}`,
                  backgroundImage: active ? 'none' : WASH.card,
                  backgroundColor: active ? 'rgba(99,102,241,.12)' : 'transparent',
                  transition: 'border-color .2s, background-color .2s, transform .2s',
                  '&:hover': { transform: 'translateY(-2px)', borderColor: active ? ACCENT.primary : LINE.strong },
                }}
              >
                <Icon sx={{ fontSize: 20, mb: 1, color: active ? ACCENT.primaryBright : 'text.disabled' }} />
                <Typography sx={{ fontWeight: 650, fontSize: TYPE.small }}>{item.label}</Typography>
                <Typography sx={{ fontSize: TYPE.micro, color: 'text.disabled', mt: 0.25 }}>
                  {item.hint}
                </Typography>
              </Box>
            )
          })}
        </Box>

        {/* --------------------------------------------------- input */}
        <AnimatePresence mode="wait">
          <motion.div key={mode} initial="initial" animate="animate" exit="exit" variants={pageVariants}>
            {mode === 'paste' && (
              <Box>
                <Stack direction="row" spacing={1.5} sx={{ mb: 1.5 }} flexWrap="wrap" useFlexGap>
                  <TextField
                    label="File name"
                    value={filePath}
                    onChange={e => setFilePath(e.target.value)}
                    sx={{ width: 220 }}
                  />
                  <FormControl size="small" sx={{ width: 190 }}>
                    <InputLabel>Language</InputLabel>
                    <Select value={language} label="Language" onChange={e => setLanguage(e.target.value)}>
                      {LANGUAGES.map(l => (
                        <MenuItem key={l.value} value={l.value}>{l.label}</MenuItem>
                      ))}
                    </Select>
                  </FormControl>
                  <Box sx={{ flex: 1 }} />
                  <Button onClick={() => setCode(SAMPLE)} sx={{ color: 'text.secondary' }}>
                    Load example
                  </Button>
                </Stack>

                <TextField
                  value={code}
                  onChange={e => setCode(e.target.value)}
                  multiline
                  minRows={16}
                  fullWidth
                  spellCheck={false}
                  InputProps={{
                    sx: {
                      fontFamily: MONO_STACK,
                      fontSize: '0.82rem',
                      lineHeight: 1.65,
                      alignItems: 'flex-start',
                    },
                  }}
                />

                <Button
                  variant="contained"
                  size="large"
                  sx={{ mt: 2 }}
                  disabled={busy || !code.trim()}
                  onClick={() => scanCode(code, filePath, language)}
                  startIcon={busy ? <CircularProgress size={15} color="inherit" /> : <PlayArrowRoundedIcon />}
                >
                  {busy ? 'Analysing…' : 'Analyse'}
                </Button>
              </Box>
            )}

            {mode === 'upload' && (
              <Box
                onDragOver={e => e.preventDefault()}
                onDrop={async e => {
                  e.preventDefault()
                  const file = e.dataTransfer.files?.[0]
                  if (file) await onUpload(file)
                }}
                onClick={() => fileInput.current?.click()}
                sx={{
                  p: 7,
                  textAlign: 'center',
                  cursor: 'pointer',
                  borderRadius: `${RADIUS.xl}px`,
                  border: `1.5px dashed ${LINE.strong}`,
                  transition: 'border-color .2s, background-color .2s',
                  '&:hover': { borderColor: ACCENT.primary, backgroundColor: 'rgba(99,102,241,.05)' },
                }}
              >
                <input
                  ref={fileInput}
                  type="file"
                  hidden
                  accept=".py,.js,.jsx,.ts,.tsx"
                  onChange={async e => {
                    const file = e.target.files?.[0]
                    if (file) await onUpload(file)
                  }}
                />
                <UploadFileRoundedIcon sx={{ fontSize: 34, color: 'text.disabled', mb: 1.5 }} />
                <Typography sx={{ fontWeight: 640, mb: 0.5 }}>
                  Drop a file here, or click to choose
                </Typography>
                <Typography variant="body2" sx={{ color: 'text.disabled' }}>
                  .py · .js · .jsx · .ts · .tsx — read in your browser, sent once for analysis
                </Typography>
              </Box>
            )}

            {mode === 'github' && (
              <Box>
                <Stack direction={{ xs: 'column', sm: 'row' }} spacing={1.5} sx={{ mb: 2 }}>
                  <TextField label="Owner" placeholder="corydolphin" value={owner}
                    onChange={e => setOwner(e.target.value)} sx={{ flex: 1 }} />
                  <TextField label="Repository" placeholder="flask-cors" value={repo}
                    onChange={e => setRepo(e.target.value)} sx={{ flex: 1 }} />
                  <Button
                    variant="contained"
                    size="large"
                    disabled={busy || !owner.trim() || !repo.trim()}
                    onClick={scanRepo}
                    startIcon={busy ? <CircularProgress size={15} color="inherit" /> : <GitHubIcon />}
                  >
                    {busy ? 'Scanning…' : 'Scan'}
                  </Button>
                </Stack>
                <Typography variant="body2" sx={{ color: 'text.disabled' }}>
                  The repository is cloned to a temporary directory and read. Nothing is
                  installed, built or executed. Unauthenticated requests are rate limited
                  by GitHub — set <code>GITHUB_TOKEN</code> on the server to raise that.
                </Typography>
              </Box>
            )}
          </motion.div>
        </AnimatePresence>

        {busy && <LinearProgress sx={{ mt: 3, borderRadius: 99 }} />}

        {error && (
          <Alert severity="error" sx={{ mt: 3 }} onClose={() => setError(null)}>
            {error}
          </Alert>
        )}

        {/* ------------------------------------------------- results */}
        {result && (
          <Box sx={{ mt: 5 }}>
            <Stack
              direction="row"
              alignItems="center"
              justifyContent="space-between"
              flexWrap="wrap"
              useFlexGap
              sx={{ mb: 2 }}
            >
              <Box>
                <Typography variant="h3" sx={{ mb: 0.4 }}>
                  {/*
                    A file that does not parse yields zero findings, and "No
                    findings" reads as a pass. It is the opposite: nothing was
                    examined. The two states must never share a headline.
                  */}
                  {notAnalysed
                    ? 'Not analysed'
                    : findings.length === 0
                      ? 'No findings'
                      : `${findings.length} finding${findings.length === 1 ? '' : 's'}`}
                </Typography>
                <Typography variant="body2" sx={{ color: 'text.disabled' }}>
                  {repoSummary ??
                    [
                      result.file_path,
                      result.lines_scanned ? `${result.lines_scanned} lines` : null,
                      result.scan_time_ms ? `${Math.round(result.scan_time_ms)}ms` : null,
                    ].filter(Boolean).join(' · ')}
                </Typography>
              </Box>
              <Stack direction="row" spacing={0.75}>
                {['critical', 'high', 'medium', 'low'].filter(s => counts[s]).map(s => (
                  <Chip key={s} size="small" variant="outlined" label={`${counts[s]} ${s}`} />
                ))}
              </Stack>
            </Stack>

            {notAnalysed ? (
              <Alert severity="warning" icon={<WarningAmberRoundedIcon />}>
                <AlertTitle sx={{ fontWeight: 680 }}>
                  This file could not be parsed, so it was not analysed
                </AlertTitle>
                <Typography variant="body2" sx={{ color: 'text.secondary', mb: 1.25 }}>
                  The analyser works on the parse tree. With no tree there is nothing to
                  follow, so zero findings here means zero code examined — not a clean
                  file. Fix the syntax and scan again.
                </Typography>
                {result.error && (
                  <Box
                    sx={{
                      p: 1.25,
                      borderRadius: `${RADIUS.md}px`,
                      border: `1px solid ${LINE.base}`,
                      fontFamily: MONO_STACK,
                      fontSize: '0.78rem',
                    }}
                  >
                    {result.error}
                  </Box>
                )}
              </Alert>
            ) : findings.length === 0 ? (
              <Box
                sx={{
                  p: 5,
                  textAlign: 'center',
                  borderRadius: `${RADIUS.lg}px`,
                  border: `1px solid ${LINE.base}`,
                  backgroundImage: WASH.card,
                }}
              >
                <Typography sx={{ fontWeight: 640, mb: 0.75 }}>
                  Nothing reported in this file
                </Typography>
                <Typography variant="body2" sx={{ color: 'text.secondary', maxWidth: 480, mx: 'auto' }}>
                  No untrusted value reached a dangerous call. That is a statement about
                  the flows this analyser models in the code it was given — it is not a
                  guarantee that the file is free of vulnerabilities.
                </Typography>
              </Box>
            ) : (
              <motion.div initial="initial" animate="animate" variants={listVariants}>
                <Stack spacing={1.25}>
                  {findings.map((finding, index) => (
                    <motion.div key={`${finding.id}-${index}`} variants={itemVariants}>
                      <FindingCard
                        finding={finding}
                        fix={fixes[finding.id]}
                        defaultOpen={findings.length === 1}
                      />
                    </motion.div>
                  ))}
                </Stack>
              </motion.div>
            )}
          </Box>
        )}
      </Box>
    </motion.div>
  )
}
