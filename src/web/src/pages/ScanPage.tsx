import { useState, useRef } from 'react'
import {
  Box,
  Card,
  CardContent,
  Typography,
  Button,
  TextField,
  Select,
  MenuItem,
  FormControl,
  InputLabel,
  Chip,
  Alert,
  CircularProgress,
  Divider,
  Tabs,
  Tab,
  Paper,
  IconButton
} from '@mui/material'
import {
  Code as CodeIcon,
  CloudUpload as UploadIcon,
  Download as DownloadIcon,
  Security as SecurityIcon,
  GitHub as GitHubIcon
} from '@mui/icons-material'
import axios from '../api/client'
import FileUpload from '../components/FileUpload'

interface Finding {
  id: string
  category: string
  severity: string
  title: string
  description: string
  code_snippet?: string
  line_number: number
  cwe_id: string
  confidence?: number
  remediation?: string
  references?: string[]
  source?: string
}

interface RemediationSuggestion {
  id: string
  vulnerability_id: string
  title: string
  description: string
  fixed_code: string
  explanation: string
  confidence: number
}

interface GeneratedTest {
  id: string
  vulnerability_id: string
  name: string
  description: string
  test_code: string
}

interface AttackFingerprint {
  fingerprint_id: string
  vulnerability_id: string
  attack_type: string
  malicious_inputs: string[]
  benign_inputs: string[]
  expected_safe_behavior: string
  verification_steps: string[]
  confidence: number
}

interface GitHubScanResult {
  owner: string
  repo: string
  url: string
  language: string
  files_count: number
  total_lines: number
  files_scanned: number
  total_findings: number
  scan_time_ms: number
  languages: Record<string, number>
  sensitive_files: string[]
  findings_by_severity: Record<string, number>
  findings_by_file: Array<{
    path: string
    language: string
    findings_count: number
    findings: Array<{
      id: string
      category: string
      severity: string
      title: string
      line_number?: number
      source?: string
      description?: string
    }>
  }>
}

interface TabPanelProps {
  children?: React.ReactNode
  index: number
  value: number
}

function TabPanel(props: TabPanelProps) {
  const { children, value, index, ...other } = props
  return (
    <div role="tabpanel" hidden={value !== index} {...other}>
      {value === index && <Box sx={{ pt: 3 }}>{children}</Box>}
    </div>
  )
}

export default function ScanPage() {
  const [tab, setTab] = useState(0)
  const [code, setCode] = useState('')
  const [language, setLanguage] = useState('python')
  const [loading, setLoading] = useState(false)
  const [progress, setProgress] = useState(0)
  const [results, setResults] = useState<Finding[]>([])
  const [suggestions, setSuggestions] = useState<RemediationSuggestion[]>([])
  const [generatedTests, setGeneratedTests] = useState<GeneratedTest[]>([])
  const [attackFingerprints, setAttackFingerprints] = useState<AttackFingerprint[]>([])
  const [error, setError] = useState('')
  const [scanId, setScanId] = useState('')
  const [scanTime, setScanTime] = useState(0)
  const [linesScanned, setLinesScanned] = useState(0)
  const [repoUrl, setRepoUrl] = useState('')
  const [repoScanLoading, setRepoScanLoading] = useState(false)
  const [repoScanError, setRepoScanError] = useState('')
  const [repoScanResult, setRepoScanResult] = useState<GitHubScanResult | null>(null)
  const progressRef = useRef<ReturnType<typeof setInterval> | null>(null)

  const startProgress = () => {
    setProgress(0)
    progressRef.current = setInterval(() => {
      setProgress(prev => Math.min(prev + 5, 95))
    }, 150)
  }

  const stopProgress = () => {
    if (progressRef.current) {
      clearInterval(progressRef.current)
      progressRef.current = null
    }
    setProgress(100)
    setTimeout(() => setProgress(0), 500)
  }

  const handleScan = async () => {
    if (!code.trim()) {
      setError('Please enter code to scan')
      return
    }

    setLoading(true)
    setError('')
    setResults([])
    setSuggestions([])
    setGeneratedTests([])
    setAttackFingerprints([])
    setScanId('')
    startProgress()

    try {
      const response = await axios.post('/api/v1/scan', {
        code,
        language
      })

      const findings = response.data.findings || []
      setResults(findings)
      setScanId(response.data.scan_id || '')
      setScanTime(response.data.scan_time_ms)
      setLinesScanned(response.data.lines_scanned)

      if (findings.length > 0) {
        const [fixResponse, testResponse, fingerprintResponse] = await Promise.all([
          axios.post('/api/v1/fix/suggest', { findings }),
          axios.post('/api/v1/tests/generate', { findings, language }),
          axios.post('/api/v1/attack-fingerprints', { findings })
        ])

        setSuggestions(fixResponse.data.suggestions || [])
        setGeneratedTests(testResponse.data.tests || [])
        setAttackFingerprints(fingerprintResponse.data.fingerprints || [])
      }

      sessionStorage.setItem('securecode.latestScan', JSON.stringify({
        findings,
        scanTime: response.data.scan_time_ms,
        linesScanned: response.data.lines_scanned,
        scannedAt: new Date().toISOString()
      }))
    } catch (err: any) {
      setError(err.response?.data?.detail || 'Scan failed. Please try again.')
    } finally {
      setLoading(false)
      stopProgress()
    }
  }

  const getSeverityColor = (severity: string) => {
    switch (severity) {
      case 'critical': return 'error'
      case 'high': return 'warning'
      case 'medium': return 'info'
      case 'low': return 'success'
      default: return 'default'
    }
  }

  const getSeverityCount = (severity: string) => {
    return results.filter(f => f.severity === severity).length
  }

  const getSuggestion = (findingId: string) => {
    return suggestions.find(suggestion => suggestion.vulnerability_id === findingId)
  }

  const getGeneratedTest = (findingId: string) => {
    return generatedTests.find(test => test.vulnerability_id === findingId)
  }

  const getAttackFingerprint = (findingId: string) => {
    return attackFingerprints.find(fingerprint => fingerprint.vulnerability_id === findingId)
  }

  const parseRepoUrl = (url: string): { owner: string; repo: string } | null => {
    const normalized = url.trim().replace(/\/$/, '')

    if (!normalized) {
      return null
    }

    const githubUrlMatch = normalized.match(/^https?:\/\/github\.com\/([^/]+)\/([^/]+)(?:\/.*)?$/i)
    if (githubUrlMatch) {
      return { owner: githubUrlMatch[1], repo: githubUrlMatch[2] }
    }

    const ownerRepoMatch = normalized.match(/^([\w-]+)\/([\w.-]+)$/)
    if (ownerRepoMatch) {
      return { owner: ownerRepoMatch[1], repo: ownerRepoMatch[2] }
    }

    return null
  }

  const handleRepoScan = async () => {
    const parsed = parseRepoUrl(repoUrl)
    if (!parsed) {
      setRepoScanError('Enter a valid GitHub repository URL or owner/repo format.')
      return
    }

    setRepoScanLoading(true)
    setRepoScanError('')
    setRepoScanResult(null)

    try {
      const response = await axios.post('/api/v1/scan/github', {
        owner: parsed.owner,
        repo: parsed.repo
      })

      setRepoScanResult(response.data)
    } catch (err: any) {
      setRepoScanError(err.response?.data?.detail || 'Repository scan failed. Please try again.')
    } finally {
      setRepoScanLoading(false)
    }
  }

  const exportResults = () => {
    const data = {
      scan_date: new Date().toISOString(),
      language,
      lines_scanned: linesScanned,
      scan_time_ms: scanTime,
      summary: {
        total: results.length,
        critical: getSeverityCount('critical'),
        high: getSeverityCount('high'),
        medium: getSeverityCount('medium'),
        low: getSeverityCount('low')
      },
      findings: results
    }
    
    const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' })
    const url = URL.createObjectURL(blob)
    const a = document.createElement('a')
    a.href = url
    a.download = `security-scan-${Date.now()}.json`
    a.click()
    URL.revokeObjectURL(url)
  }

  return (
    <Box>
      <Typography variant="h4" sx={{ mb: 3, fontWeight: 600, display: 'flex', alignItems: 'center', gap: 1 }}>
        <SecurityIcon color="primary" />
        Scan Code
      </Typography>

      {/* Tab Selection */}
      <Paper sx={{ mb: 3 }}>
        <Tabs 
          value={tab} 
          onChange={(_, v) => setTab(v)}
          variant="fullWidth"
          sx={{ borderBottom: 1, borderColor: 'divider' }}
        >
          <Tab icon={<CodeIcon />} label="Paste Code" iconPosition="start" />
          <Tab icon={<UploadIcon />} label="Upload Files" iconPosition="start" />
          <Tab icon={<GitHubIcon />} label="GitHub Repo" iconPosition="start" />
        </Tabs>
      </Paper>

      {/* Code Input Tab */}
      <TabPanel value={tab} index={0}>
        <Card sx={{ mb: 3 }}>
          <CardContent>
            <Typography variant="h6" sx={{ mb: 2 }}>Code Input</Typography>
            
            <FormControl sx={{ minWidth: 200, mb: 2 }}>
              <InputLabel>Language</InputLabel>
              <Select
                value={language}
                label="Language"
                onChange={(e) => setLanguage(e.target.value)}
              >
                <MenuItem value="python">Python</MenuItem>
                <MenuItem value="javascript">JavaScript</MenuItem>
                <MenuItem value="typescript">TypeScript</MenuItem>
                <MenuItem value="java">Java</MenuItem>
                <MenuItem value="go">Go</MenuItem>
                <MenuItem value="rust">Rust</MenuItem>
              </Select>
            </FormControl>

            <TextField
              fullWidth
              multiline
              rows={15}
              placeholder="Paste your code here to scan for vulnerabilities..."
              value={code}
              onChange={(e) => setCode(e.target.value)}
              sx={{ mb: 2 }}
            />

            <Box display="flex" alignItems="center" gap={2}>
              <Button
                variant="contained"
                size="large"
                startIcon={loading ? <CircularProgress size={20} color="inherit" /> : undefined}
                onClick={handleScan}
                disabled={loading || !code.trim()}
                sx={{ 
                  background: 'linear-gradient(90deg, #6366f1 0%, #8b5cf6 100%)',
                  px: 4
                }}
              >
                {loading ? 'Scanning...' : 'Run Security Scan'}
              </Button>

              {loading && progress > 0 && (
                <Box sx={{ flex: 1, maxWidth: 200 }}>
                  <CircularProgress variant="determinate" value={progress} size={36} />
                </Box>
              )}
            </Box>
          </CardContent>
        </Card>
      </TabPanel>

      {/* File Upload Tab */}
      <TabPanel value={tab} index={1}>
        <FileUpload />
      </TabPanel>

      {/* GitHub Repo Scan Tab */}
      <TabPanel value={tab} index={2}>
        <Card sx={{ mb: 3 }}>
          <CardContent>
            <Typography variant="h6" sx={{ mb: 2 }}>GitHub Repository Scan</Typography>

            <TextField
              fullWidth
              label="GitHub repository URL or owner/repo"
              placeholder="https://github.com/owner/repo or owner/repo"
              value={repoUrl}
              onChange={(e) => setRepoUrl(e.target.value)}
              sx={{ mb: 2 }}
            />

            <Box display="flex" gap={2} flexWrap="wrap">
              <Button
                variant="contained"
                size="large"
                startIcon={repoScanLoading ? <CircularProgress size={20} color="inherit" /> : <GitHubIcon />}
                onClick={handleRepoScan}
                disabled={repoScanLoading || !repoUrl.trim()}
                sx={{
                  background: 'linear-gradient(90deg, #0f172a 0%, #1d4ed8 100%)',
                  px: 4
                }}
              >
                {repoScanLoading ? 'Scanning repository...' : 'Scan GitHub Repo'}
              </Button>
            </Box>
          </CardContent>
        </Card>

        {repoScanError && (
          <Alert severity="error" sx={{ mb: 3 }}>
            {repoScanError}
          </Alert>
        )}

        {repoScanResult && (
          <Card sx={{ bgcolor: '#0e1727', color: '#fff' }}>
            <CardContent sx={{ color: '#fff' }}>
              <Typography variant="h6" sx={{ mb: 2, color: '#fff' }}>
                Repository Scan Result
              </Typography>

              <Box display="grid" gridTemplateColumns="repeat(auto-fit, minmax(220px, 1fr))" gap={2} sx={{ mb: 3 }}>
                <Paper sx={{ p: 2, bgcolor: '#13233d', color: '#fff' }}>
                  <Typography variant="subtitle2" color="#fff">Repository</Typography>
                  <Typography color="#fff">{repoScanResult.owner}/{repoScanResult.repo}</Typography>
                  <Typography variant="caption" component="a" href={repoScanResult.url} target="_blank" rel="noopener noreferrer" sx={{ display: 'block', mt: 1 }} color="#93c5fd">
                    View on GitHub
                  </Typography>
                </Paper>
                <Paper sx={{ p: 2, bgcolor: '#13233d', color: '#fff' }}>
                  <Typography variant="subtitle2" color="#fff">Primary Language</Typography>
                  <Typography color="#fff">{repoScanResult.language}</Typography>
                </Paper>
                <Paper sx={{ p: 2, bgcolor: '#13233d', color: '#fff' }}>
                  <Typography variant="subtitle2" color="#fff">Files Scanned</Typography>
                  <Typography color="#fff">{repoScanResult.files_scanned}/{repoScanResult.files_count}</Typography>
                </Paper>
                <Paper sx={{ p: 2, bgcolor: '#13233d', color: '#fff' }}>
                  <Typography variant="subtitle2" color="#fff">Findings</Typography>
                  <Typography color="#fff">{repoScanResult.total_findings}</Typography>
                </Paper>
                <Paper sx={{ p: 2, bgcolor: '#13233d', color: '#fff' }}>
                  <Typography variant="subtitle2" color="#fff">Scan Time</Typography>
                  <Typography color="#fff">{repoScanResult.scan_time_ms.toFixed(0)} ms</Typography>
                </Paper>
              </Box>

              <Box display="flex" gap={2} flexWrap="wrap" sx={{ mb: 3 }}>
                {Object.entries(repoScanResult.findings_by_severity).map(([severity, count]) => (
                  <Paper key={severity} sx={{ p: 2, minWidth: 120, textAlign: 'center', bgcolor: '#13233d', color: '#fff' }}>
                    <Typography variant="h5" fontWeight={600} color="#fff">{count}</Typography>
                    <Typography variant="caption" color="#fff" sx={{ textTransform: 'capitalize' }}>{severity}</Typography>
                  </Paper>
                ))}
              </Box>

              {repoScanResult.sensitive_files.length > 0 && (
                <Box sx={{ mb: 2 }}>
                  <Typography variant="subtitle2" sx={{ mb: 1 }}>Sensitive files detected</Typography>
                  <Box display="flex" gap={1} flexWrap="wrap">
                    {repoScanResult.sensitive_files.map((file) => (
                      <Chip key={file} label={file} size="small" />
                    ))}
                  </Box>
                </Box>
              )}

              <Divider sx={{ mb: 2 }} />

              {repoScanResult.findings_by_file.length > 0 ? (
                repoScanResult.findings_by_file.map((fileResult, index) => (
                  <Box key={index} sx={{ mb: 3, color: 'text.primary' }}>
                    <Typography variant="subtitle1" sx={{ mb: 1 }} color="text.primary">{fileResult.path}</Typography>
                    <Typography variant="body2" color="text.secondary" sx={{ mb: 1 }}>
                      {fileResult.findings_count} findings in {fileResult.language}
                    </Typography>
                    {fileResult.findings.map((finding) => (
                      <Paper key={finding.id} sx={{ p: 2, mb: 1, borderRadius: 1, bgcolor: '#13233d', color: '#fff' }}>
                        <Typography variant="subtitle2" sx={{ mb: 1 }} color="#fff">{finding.title}</Typography>
                        <Box display="flex" gap={1} flexWrap="wrap">
                          <Chip label={`Severity: ${finding.severity}`} size="small" color="primary" />
                          <Chip label={`Category: ${finding.category}`} size="small" />
                          {finding.line_number && <Chip label={`Line ${finding.line_number}`} size="small" />}
                          {finding.source && (
                            <Chip
                              label={finding.source === 'ml' ? 'ML detected' : finding.source === 'pattern' ? 'Rule-based' : finding.source}
                              size="small"
                              variant="outlined"
                            />
                          )}
                        </Box>
                      </Paper>
                    ))}
                  </Box>
                ))
              ) : (
                <Alert severity="success">No code-level findings were found in this repository scan.</Alert>
              )}
            </CardContent>
          </Card>
        )}
      </TabPanel>

      {/* Error Display */}
      {error && (
        <Alert severity="error" sx={{ mb: 3 }}>
          {error}
        </Alert>
      )}

      {scanId && results.length === 0 && !loading && (
        <Card sx={{ mb: 3, border: '1px solid', borderColor: 'success.light' }}>
          <CardContent>
            <Alert severity="success" sx={{ mb: 1 }}>
              No vulnerabilities found. Your code passed all security checks.
            </Alert>
            <Typography variant="caption" color="text.secondary" sx={{ fontFamily: 'monospace' }}>
              Scan ID: {scanId}
            </Typography>
          </CardContent>
        </Card>
      )}

      {/* Results Display */}
      {results.length > 0 && (
        <Card sx={{ bgcolor: '#0e1727', color: '#fff' }}>
          <CardContent sx={{ color: '#fff' }}>
            {/* Summary Cards */}
            <Box display="flex" justifyContent="space-between" alignItems="center" sx={{ mb: 2 }}>
              <Box>
                <Typography variant="h6" sx={{ color: 'text.primary' }}>
                  Scan Results ({results.length} findings)
                </Typography>
                {scanId && <Typography variant="caption" sx={{ color: '#cbd5e1', fontFamily: 'monospace' }}>Scan ID: {scanId}</Typography>}
              </Box>
              <Box display="flex" gap={1}>
                <Chip label={`${scanTime.toFixed(0)}ms`} size="small" color="primary" variant="outlined" />
                <Chip label={`${linesScanned} lines`} size="small" variant="outlined" />
                <IconButton size="small" onClick={exportResults} color="primary">
                  <DownloadIcon />
                </IconButton>
              </Box>
            </Box>

            {/* Severity Summary */}
            <Box display="flex" gap={2} flexWrap="wrap" sx={{ mb: 3 }}>
              <Paper sx={{ p: 2, minWidth: 80, textAlign: 'center', bgcolor: '#13233d', color: '#fff' }}>
                <Typography variant="h4" color="#fca5a5">
                  {getSeverityCount('critical')}
                </Typography>
                <Typography variant="caption" color="text.primary">Critical</Typography>
              </Paper>
              <Paper sx={{ p: 2, minWidth: 80, textAlign: 'center', bgcolor: '#13233d', color: '#fff' }}>
                <Typography variant="h4" color="#fcd34d">
                  {getSeverityCount('high')}
                </Typography>
                <Typography variant="caption" color="text.primary">High</Typography>
              </Paper>
              <Paper sx={{ p: 2, minWidth: 80, textAlign: 'center', bgcolor: '#13233d', color: '#fff' }}>
                <Typography variant="h4" color="#93c5fd">
                  {getSeverityCount('medium')}
                </Typography>
                <Typography variant="caption" color="text.primary">Medium</Typography>
              </Paper>
              <Paper sx={{ p: 2, minWidth: 80, textAlign: 'center', bgcolor: '#13233d', color: '#fff' }}>
                <Typography variant="h4" color="#86efac">
                  {getSeverityCount('low')}
                </Typography>
                <Typography variant="caption" color="text.primary">Low</Typography>
              </Paper>
            </Box>

            <Divider sx={{ mb: 2 }} />

            {/* Findings List */}
            {results.map((finding, index) => (
              <Box 
                key={index}
                sx={{ 
                  p: 2, 
                  mb: 2, 
                  borderRadius: 2,
                  border: '1px solid',
                  borderColor: 'divider',
                  backgroundColor: '#13233d',
                  color: '#fff'
                }}
              >
                <Box display="flex" justifyContent="space-between" alignItems="center" sx={{ mb: 1 }}>
                  <Typography variant="subtitle1" fontWeight={600} color="text.primary">
                    {finding.title}
                  </Typography>
                  <Chip 
                    label={finding.severity} 
                    color={getSeverityColor(finding.severity) as any}
                    size="small"
                  />
                </Box>

                <Box display="flex" gap={1} flexWrap="wrap" sx={{ mb: 1 }}>
                  <Chip label={`Finding ID: ${finding.id}`} size="small" variant="outlined" sx={{ color: '#cbd5e1', borderColor: '#64748b', fontFamily: 'monospace' }} />
                  {getAttackFingerprint(finding.id) && <Chip label={`Fingerprint ID: ${getAttackFingerprint(finding.id)?.fingerprint_id}`} size="small" variant="outlined" sx={{ color: '#fed7aa', borderColor: '#fb923c', fontFamily: 'monospace' }} />}
                </Box>
                
                <Typography variant="body2" color="text.primary" sx={{ mb: 1 }}>
                  {finding.description}
                </Typography>

                {/* Code Snippet Display */}
                {finding.code_snippet && (
                  <Box
                    sx={{
                      p: 1.5,
                      mt: 1,
                      mb: 1,
                      borderRadius: 1,
                      bgcolor: 'grey.900',
                      fontFamily: 'monospace',
                      fontSize: '0.75rem',
                      overflow: 'auto'
                    }}
                  >
                    <Typography 
                      component="pre" 
                      sx={{ 
                        color: 'grey.300', 
                        fontFamily: 'monospace',
                        fontSize: '0.75rem',
                        whiteSpace: 'pre-wrap',
                        m: 0
                      }}
                    >
                      {finding.code_snippet}
                    </Typography>
                  </Box>
                )}
                
                <Box display="flex" gap={2} flexWrap="wrap">
                  <Chip label={`Line ${finding.line_number}`} size="small" variant="outlined" />
                  <Chip label={finding.cwe_id || 'N/A'} size="small" variant="outlined" />
                  <Chip label={finding.category} size="small" variant="outlined" />
                  {typeof finding.confidence === 'number' && (
                    <Chip label={`${Math.round(finding.confidence * 100)}% confidence`} size="small" variant="outlined" />
                  )}
                  {finding.source && (
                    <Chip
                      label={finding.source === 'ml' ? 'ML detected' : finding.source === 'pattern' ? 'Rule-based' : finding.source}
                      size="small"
                      variant="outlined"
                      color={finding.source === 'ml' ? 'primary' : 'default'}
                    />
                  )}
                </Box>

                {finding.remediation && (
                  <Paper sx={{ p: 2, mt: 2, bgcolor: '#f0fdf4', color: '#14532d', border: '1px solid', borderColor: 'success.light' }}>
                    <Typography variant="subtitle2" color="success.dark" gutterBottom>
                      Recommended Remediation
                    </Typography>
                    <Typography component="pre" sx={{ m: 0, whiteSpace: 'pre-wrap', fontFamily: 'monospace', fontSize: '0.8rem', color: '#14532d' }}>
                      {finding.remediation}
                    </Typography>
                  </Paper>
                )}

                {getSuggestion(finding.id) && (
                  <Paper sx={{ p: 2, mt: 2, bgcolor: '#eff6ff', color: '#172554', border: '1px solid', borderColor: 'primary.light' }}>
                    <Typography variant="subtitle2" color="primary.dark" gutterBottom>
                      Fix Suggestion: {getSuggestion(finding.id)?.title}
                    </Typography>
                    <Typography variant="body2" sx={{ mb: 1, color: '#172554' }}>
                      {getSuggestion(finding.id)?.explanation}
                    </Typography>
                    <Typography component="pre" sx={{ m: 0, p: 1.5, borderRadius: 1, bgcolor: 'grey.900', color: '#f8fafc', whiteSpace: 'pre-wrap', fontFamily: 'monospace', fontSize: '0.75rem', overflow: 'auto' }}>
                      {getSuggestion(finding.id)?.fixed_code}
                    </Typography>
                  </Paper>
                )}

                {getGeneratedTest(finding.id) && (
                  <Paper sx={{ p: 2, mt: 2, bgcolor: 'background.default' }}>
                    <Typography variant="subtitle2" gutterBottom>
                      Generated Security Test: {getGeneratedTest(finding.id)?.name}
                    </Typography>
                    <Typography component="pre" sx={{ m: 0, p: 1.5, borderRadius: 1, bgcolor: 'grey.900', color: 'grey.200', whiteSpace: 'pre-wrap', fontFamily: 'monospace', fontSize: '0.75rem', overflow: 'auto', maxHeight: 260 }}>
                      {getGeneratedTest(finding.id)?.test_code}
                    </Typography>
                  </Paper>
                )}

                {getAttackFingerprint(finding.id) && (
                  <Paper sx={{ p: 2, mt: 2, bgcolor: '#fff7ed', color: '#431407', border: '1px solid', borderColor: 'warning.light' }}>
                    <Box display="flex" justifyContent="space-between" gap={2} flexWrap="wrap" sx={{ mb: 1 }}>
                      <Box>
                        <Typography variant="subtitle2" color="warning.dark">
                          Attack fingerprint: {getAttackFingerprint(finding.id)?.attack_type.replace(/_/g, ' ')}
                        </Typography>
                        <Typography variant="caption" sx={{ color: '#7c2d12', fontFamily: 'monospace' }}>
                          ID: {getAttackFingerprint(finding.id)?.fingerprint_id}
                        </Typography>
                      </Box>
                      <Chip label={`${Math.round((getAttackFingerprint(finding.id)?.confidence || 0) * 100)}% confidence`} size="small" color="warning" />
                    </Box>
                    <Typography variant="body2" sx={{ mb: 1, color: '#431407' }}>
                      {getAttackFingerprint(finding.id)?.expected_safe_behavior}
                    </Typography>
                    <Typography variant="caption" sx={{ color: '#7c2d12' }}>Malicious verification inputs</Typography>
                    <Box display="flex" gap={1} flexWrap="wrap" sx={{ mb: 1 }}>
                      {getAttackFingerprint(finding.id)?.malicious_inputs.map(input => <Chip key={input} label={input} size="small" color="error" variant="outlined" />)}
                    </Box>
                    <Typography variant="caption" sx={{ color: '#7c2d12' }}>Benign behaviour controls</Typography>
                    <Box display="flex" gap={1} flexWrap="wrap">
                      {getAttackFingerprint(finding.id)?.benign_inputs.map(input => <Chip key={input} label={input} size="small" color="success" variant="outlined" />)}
                    </Box>
                  </Paper>
                )}

                {finding.references && finding.references.length > 0 && (
                  <Box sx={{ mt: 2 }}>
                    <Typography variant="caption" color="text.secondary">
                      References: {finding.references.join(', ')}
                    </Typography>
                  </Box>
                )}
              </Box>
            ))}

            {results.length === 0 && !loading && (
              <Alert severity="success">
                No vulnerabilities found! Your code passes all security checks.
              </Alert>
            )}
          </CardContent>
        </Card>
      )}
    </Box>
  )
}
