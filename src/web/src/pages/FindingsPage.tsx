import { useMemo, useState } from 'react'
import { Link as RouterLink } from 'react-router-dom'
import { Alert, Box, Button, Card, CardContent, Chip, FormControl, InputLabel, MenuItem, Select, Stack, TextField, Typography } from '@mui/material'

interface Finding { id: string; category: string; severity: string; title: string; description: string; line_number: number; cwe_id?: string; file_path?: string }
interface StoredScan { findings: Finding[] }

export default function FindingsPage() {
  const stored = sessionStorage.getItem('securecode.latestScan')
  const findings: Finding[] = stored ? (JSON.parse(stored) as StoredScan).findings : []
  const [search, setSearch] = useState('')
  const [severity, setSeverity] = useState('all')
  const filtered = useMemo(() => findings.filter(finding =>
    (severity === 'all' || finding.severity === severity) &&
    `${finding.title} ${finding.description} ${finding.category}`.toLowerCase().includes(search.toLowerCase())
  ), [findings, search, severity])

  return <Box>
    <Typography variant="h4" fontWeight={700} sx={{ mb: 1 }}>Findings</Typography>
    <Typography color="text.secondary" sx={{ mb: 3 }}>Results from the latest scan in this browser session.</Typography>
    {!findings.length ? <Alert severity="info" action={<Button component={RouterLink} to="/scan" color="inherit">Scan code</Button>}>No scan findings are available yet.</Alert> : <>
      <Card sx={{ mb: 3 }}><CardContent><Stack direction={{ xs: 'column', sm: 'row' }} spacing={2}><TextField label="Search findings" value={search} onChange={event => setSearch(event.target.value)} fullWidth /><FormControl sx={{ minWidth: 160 }}><InputLabel>Severity</InputLabel><Select value={severity} label="Severity" onChange={event => setSeverity(event.target.value)}><MenuItem value="all">All severities</MenuItem>{['critical', 'high', 'medium', 'low'].map(value => <MenuItem key={value} value={value}>{value}</MenuItem>)}</Select></FormControl></Stack></CardContent></Card>
      <Stack spacing={1.5}>{filtered.map(finding => <Card key={finding.id} variant="outlined"><CardContent><Box display="flex" justifyContent="space-between" gap={2} flexWrap="wrap"><Box><Typography fontWeight={700}>{finding.title}</Typography><Typography variant="body2" color="text.secondary">{finding.description}</Typography></Box><Chip label={finding.severity} color={finding.severity === 'critical' ? 'error' : finding.severity === 'high' ? 'warning' : 'info'} /></Box><Stack direction="row" spacing={1} flexWrap="wrap" sx={{ mt: 1.5 }}><Chip label={finding.category} size="small" variant="outlined" /><Chip label={`Line ${finding.line_number}`} size="small" variant="outlined" />{finding.cwe_id && <Chip label={finding.cwe_id} size="small" variant="outlined" />}</Stack></CardContent></Card>)}</Stack>
      {!filtered.length && <Alert severity="info">No findings match the active filters.</Alert>}
    </>}
  </Box>
}
