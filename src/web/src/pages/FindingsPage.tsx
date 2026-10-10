import { useMemo, useState } from 'react'
import { Link as RouterLink } from 'react-router-dom'
import {
  Alert,
  Box,
  Button,
  Chip,
  CircularProgress,
  FormControl,
  InputLabel,
  MenuItem,
  Select,
  Stack,
  TextField,
  Typography,
} from '@mui/material'
import { useQuery } from '@tanstack/react-query'
import { motion } from 'framer-motion'

import axios from '../api/client'
import { itemVariants, listVariants } from '../design/motion'
import { LINE, MONO_STACK, RADIUS, TYPE, WASH } from '../design/tokens'
import { SeverityChip } from '../components/viz/Primitives'

/**
 * Findings across every recorded scan.
 *
 * This previously read `sessionStorage`, which meant the page was empty in a
 * new tab, empty after a reload, and empty for anyone the link was sent to —
 * while the server held the results the whole time. It now reads
 * /api/v1/findings, so the page shows what is actually open and survives
 * everything a browser does to a session.
 */

interface Finding {
  id: string
  occurrences?: number
  category: string
  severity: string
  title: string
  description: string
  line_number: number | null
  cwe_id?: string | null
  file_path?: string | null
  language?: string | null
  scan_id?: string
  scanned_at?: string | null
  remediation?: string | null
}

const SEVERITIES = ['critical', 'high', 'medium', 'low', 'info'] as const

export default function FindingsPage() {
  const [search, setSearch] = useState('')
  const [severity, setSeverity] = useState('all')

  const query = useQuery<{
    findings: Finding[]
    count: number
    truncated: boolean
    occurrences: number
  }>({
    queryKey: ['findings', 'page'],
    queryFn: async () => (await axios.get('/api/v1/findings?limit=500')).data,
  })

  const findings = query.data?.findings ?? []

  const filtered = useMemo(() => {
    const needle = search.trim().toLowerCase()
    return findings.filter(finding => {
      if (severity !== 'all' && finding.severity !== severity) return false
      if (!needle) return true
      return `${finding.title} ${finding.description} ${finding.category} ${finding.file_path ?? ''} ${finding.cwe_id ?? ''}`
        .toLowerCase()
        .includes(needle)
    })
  }, [findings, search, severity])

  const counts = useMemo(() => {
    const out: Record<string, number> = {}
    for (const finding of findings) out[finding.severity] = (out[finding.severity] ?? 0) + 1
    return out
  }, [findings])

  return (
    <Box>
      <Typography variant="h1" sx={{ mb: 1 }}>
        Findings
      </Typography>
      <Typography sx={{ color: 'text.secondary', mb: 3.5 }}>
        Every open issue on this server, newest scan first. Each one names the source
        where untrusted input entered and the sink it reached. Re-scanning a file does
        not add a row -- the same issue at the same line stays one row and counts up.
      </Typography>

      {query.isLoading && (
        <Stack direction="row" spacing={1.5} alignItems="center" sx={{ py: 6 }}>
          <CircularProgress size={18} />
          <Typography variant="body2" sx={{ color: 'text.secondary' }}>
            Loading findings…
          </Typography>
        </Stack>
      )}

      {query.isError && (
        <Alert
          severity="error"
          action={
            <Button color="inherit" size="small" onClick={() => void query.refetch()}>
              Retry
            </Button>
          }
        >
          Could not reach the scanner API. This is a connection problem, not a clean
          result — check the API URL in settings.
        </Alert>
      )}

      {query.isSuccess && findings.length === 0 && (
        <Alert
          severity="info"
          action={
            <Button component={RouterLink} to="/scan" color="inherit" size="small">
              Scan code
            </Button>
          }
        >
          No findings have been recorded yet.
        </Alert>
      )}

      {findings.length > 0 && (
        <>
          <Stack
            direction={{ xs: 'column', md: 'row' }}
            spacing={1.5}
            alignItems={{ md: 'center' }}
            sx={{ mb: 2.5 }}
          >
            <TextField
              placeholder="Search title, file, CWE…"
              value={search}
              onChange={event => setSearch(event.target.value)}
              sx={{ flex: 1, minWidth: 220 }}
            />
            <FormControl sx={{ minWidth: 180 }} size="small">
              <InputLabel>Severity</InputLabel>
              <Select
                value={severity}
                label="Severity"
                onChange={event => setSeverity(event.target.value)}
              >
                <MenuItem value="all">All severities ({findings.length})</MenuItem>
                {SEVERITIES.filter(level => counts[level]).map(level => (
                  <MenuItem key={level} value={level}>
                    {level} ({counts[level]})
                  </MenuItem>
                ))}
              </Select>
            </FormControl>
          </Stack>

          {query.data?.truncated && (
            <Alert severity="info" sx={{ mb: 2 }}>
              Showing the most recent {findings.length} findings. Older ones are on the
              server but not listed here.
            </Alert>
          )}

          <motion.div initial="initial" animate="animate" variants={listVariants}>
            <Stack spacing={1.25}>
              {filtered.map(finding => (
                <motion.div key={`${finding.scan_id}-${finding.id}`} variants={itemVariants}>
                  <Box
                    sx={{
                      p: 2.25,
                      borderRadius: `${RADIUS.lg}px`,
                      border: `1px solid ${LINE.base}`,
                      backgroundImage: WASH.card,
                      transition: 'border-color .2s',
                      '&:hover': { borderColor: LINE.strong },
                    }}
                  >
                    <Stack
                      direction="row"
                      justifyContent="space-between"
                      alignItems="flex-start"
                      gap={2}
                    >
                      <Box sx={{ minWidth: 0 }}>
                        <Typography sx={{ fontWeight: 680, mb: 0.4 }}>
                          {finding.title}
                        </Typography>
                        <Typography variant="body2" sx={{ color: 'text.secondary' }}>
                          {finding.description}
                        </Typography>
                      </Box>
                      <SeverityChip severity={finding.severity} />
                    </Stack>

                    <Stack direction="row" spacing={0.75} flexWrap="wrap" useFlexGap sx={{ mt: 1.75 }}>
                      {finding.file_path && (
                        <Chip
                          size="small"
                          variant="outlined"
                          label={
                            finding.line_number
                              ? `${finding.file_path}:${finding.line_number}`
                              : finding.file_path
                          }
                          sx={{ fontFamily: MONO_STACK, fontSize: TYPE.micro }}
                        />
                      )}
                      <Chip size="small" variant="outlined" label={finding.category} />
                      {finding.cwe_id && (
                        <Chip size="small" variant="outlined" label={finding.cwe_id} />
                      )}
                      {(finding.occurrences ?? 1) > 1 && (
                        <Chip
                          size="small"
                          variant="outlined"
                          label={`seen ${finding.occurrences}x`}
                        />
                      )}
                      {finding.language && (
                        <Chip size="small" variant="outlined" label={finding.language} />
                      )}
                    </Stack>
                  </Box>
                </motion.div>
              ))}
            </Stack>
          </motion.div>

          {filtered.length === 0 && (
            <Alert severity="info" sx={{ mt: 2 }}>
              No findings match the active filters.
            </Alert>
          )}
        </>
      )}
    </Box>
  )
}
