import { useEffect, useMemo, useState } from 'react'
import { Link as RouterLink } from 'react-router-dom'
import { Alert, Box, Button, Card, CardContent, Chip, Grid, LinearProgress, Stack, Typography } from '@mui/material'
import { Security, PlayArrow, CheckCircleOutline } from '@mui/icons-material'
import axios from '../api/client'

interface Finding { severity: string; category: string; title: string; line_number: number }
interface StoredScan { findings: Finding[]; scanTime: number; linesScanned: number; scannedAt: string }

const severities = ['critical', 'high', 'medium', 'low']

export default function Dashboard() {
  const [latestScan, setLatestScan] = useState<StoredScan | null>(null)
  const [healthy, setHealthy] = useState<boolean | null>(null)

  useEffect(() => {
    const stored = sessionStorage.getItem('securecode.latestScan')
    if (stored) setLatestScan(JSON.parse(stored))
    axios.get('/health').then(() => setHealthy(true)).catch(() => setHealthy(false))
  }, [])

  const counts = useMemo(() => Object.fromEntries(severities.map(severity => [
    severity,
    latestScan?.findings.filter(finding => finding.severity === severity).length || 0
  ])), [latestScan])

  return (
    <Box>
      <Box display="flex" justifyContent="space-between" alignItems="flex-start" gap={2} flexWrap="wrap" sx={{ mb: 4 }}>
        <Box>
          <Typography variant="h4" fontWeight={700}>Security workspace</Typography>
          <Typography color="text.secondary">Scan code, review evidence, and generate verification-ready security tests.</Typography>
        </Box>
        <Stack direction="row" spacing={1} alignItems="center">
          {healthy === null ? <LinearProgress sx={{ width: 80 }} /> : <Chip icon={<CheckCircleOutline />} label={healthy ? 'API connected' : 'API unavailable'} color={healthy ? 'success' : 'error'} />}
          <Button component={RouterLink} to="/scan" variant="contained" startIcon={<PlayArrow />}>New scan</Button>
        </Stack>
      </Box>

      {!latestScan ? (
        <Card sx={{ border: '1px dashed', borderColor: 'primary.main', textAlign: 'center', py: 6 }}>
          <CardContent>
            <Security color="primary" sx={{ fontSize: 44, mb: 1 }} />
            <Typography variant="h6">No scan in this session</Typography>
            <Typography color="text.secondary" sx={{ mb: 2 }}>Run a scan to populate findings, remediation suggestions, tests, and attack fingerprints.</Typography>
            <Button component={RouterLink} to="/scan" variant="contained">Scan code</Button>
          </CardContent>
        </Card>
      ) : (
        <>
          <Grid container spacing={2} sx={{ mb: 3 }}>
            <Grid item xs={12} sm={6} md={3}><Card><CardContent><Typography color="text.secondary">Findings</Typography><Typography variant="h3">{latestScan.findings.length}</Typography><Typography variant="caption">{latestScan.linesScanned} lines scanned</Typography></CardContent></Card></Grid>
            {severities.map(severity => <Grid item xs={6} sm={3} md={2} key={severity}><Card><CardContent><Typography color="text.secondary" sx={{ textTransform: 'capitalize' }}>{severity}</Typography><Typography variant="h4" color={`${severity}.main`}>{counts[severity]}</Typography></CardContent></Card></Grid>)}
          </Grid>
          <Card>
            <CardContent>
              <Typography variant="h6" sx={{ mb: 1 }}>Latest scan</Typography>
              <Typography color="text.secondary" variant="body2" sx={{ mb: 2 }}>Completed {new Date(latestScan.scannedAt).toLocaleString()} in {latestScan.scanTime.toFixed(0)} ms.</Typography>
              {latestScan.findings.length ? <Stack spacing={1}>{latestScan.findings.slice(0, 5).map((finding, index) => <Box key={`${finding.title}-${index}`} display="flex" justifyContent="space-between" gap={2} sx={{ p: 1.5, borderRadius: 1, bgcolor: 'background.default' }}><Box><Typography fontWeight={600}>{finding.title}</Typography><Typography variant="caption" color="text.secondary">{finding.category} · line {finding.line_number}</Typography></Box><Chip label={finding.severity} color={finding.severity === 'critical' ? 'error' : finding.severity === 'high' ? 'warning' : 'info'} size="small" /></Box>)}</Stack> : <Alert severity="success">No findings in the latest scan.</Alert>}
            </CardContent>
          </Card>
        </>
      )}
    </Box>
  )
}
