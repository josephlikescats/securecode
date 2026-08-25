import { type ChangeEvent, type DragEvent, type ReactNode, useRef, useState } from 'react'
import { Alert, Box, Button, Chip, LinearProgress, Paper, Stack, Typography } from '@mui/material'
import { CloudUpload, DeleteOutline, InsertDriveFile } from '@mui/icons-material'
import axios from '../api/client'

interface Finding { id: string; title: string; severity: string; description: string; line_number: number; cwe_id?: string }
interface FileResult { file_name: string; language: string; findings?: Finding[]; error?: string }
interface ProjectResult { total_files: number; total_findings: number; scan_time_ms: number; by_severity: Record<string, number>; results: FileResult[] }

export default function FileUpload() {
  const inputRef = useRef<HTMLInputElement>(null)
  const [files, setFiles] = useState<File[]>([])
  const [isDragging, setIsDragging] = useState(false)
  const [loading, setLoading] = useState(false)
  const [result, setResult] = useState<ProjectResult | null>(null)
  const [error, setError] = useState('')

  const addFiles = (incoming: File[]) => setFiles(current => {
    const existing = new Set(current.map(file => `${file.name}:${file.size}:${file.lastModified}`))
    return [...current, ...incoming.filter(file => !existing.has(`${file.name}:${file.size}:${file.lastModified}`))]
  })
  const selectFiles = (event: ChangeEvent<HTMLInputElement>) => {
    addFiles(Array.from(event.target.files || []))
    event.target.value = ''
  }
  const dropFiles = (event: DragEvent<HTMLDivElement>) => {
    event.preventDefault(); setIsDragging(false); addFiles(Array.from(event.dataTransfer.files))
  }
  const scan = async () => {
    if (!files.length) return
    setLoading(true); setError(''); setResult(null)
    try {
      const body = new FormData()
      files.forEach(file => body.append('files', file, file.name))
      const response = await axios.post<ProjectResult>('/api/v1/scan/project', body, { headers: { 'Content-Type': 'multipart/form-data' } })
      setResult(response.data)
    } catch (requestError: any) {
      setError(requestError.response?.data?.detail || 'The project scan could not be completed.')
    } finally { setLoading(false) }
  }

  return <Box>
    <Paper variant="outlined" onDragOver={event => { event.preventDefault(); setIsDragging(true) }} onDragLeave={() => setIsDragging(false)} onDrop={dropFiles} onClick={() => inputRef.current?.click()} sx={{ p: 5, textAlign: 'center', cursor: 'pointer', borderStyle: 'dashed', borderWidth: 2, borderColor: isDragging ? 'primary.main' : 'divider', bgcolor: isDragging ? 'action.hover' : 'background.paper' }}>
      <input ref={inputRef} type="file" multiple onChange={selectFiles} style={{ display: 'none' }} />
      <CloudUpload color="primary" sx={{ fontSize: 44 }} /><Typography variant="h6" sx={{ mt: 1 }}>Drop source files here</Typography><Typography color="text.secondary">or click to select files for a single project scan</Typography>
    </Paper>
    {files.length > 0 && <CardSection title={`${files.length} selected file${files.length === 1 ? '' : 's'}`} action={<Button color="inherit" size="small" startIcon={<DeleteOutline />} onClick={() => { setFiles([]); setResult(null) }}>Clear</Button>}><Stack spacing={.75}>{files.map((file, index) => <Box key={`${file.name}-${file.lastModified}-${index}`} display="flex" justifyContent="space-between" alignItems="center" sx={{ p: 1, borderRadius: 1, bgcolor: 'background.default' }}><Stack direction="row" spacing={1} alignItems="center"><InsertDriveFile fontSize="small" /><Typography variant="body2">{file.name}</Typography></Stack><Stack direction="row" spacing={1} alignItems="center"><Chip size="small" label={`${Math.ceil(file.size / 1024)} KB`} /><Button size="small" onClick={() => setFiles(current => current.filter((_, fileIndex) => fileIndex !== index))}>Remove</Button></Stack></Box>)}</Stack><Button variant="contained" onClick={scan} disabled={loading} sx={{ mt: 2 }}>{loading ? 'Scanning files…' : `Scan ${files.length} file${files.length === 1 ? '' : 's'}`}</Button>{loading && <LinearProgress sx={{ mt: 2 }} />}</CardSection>}
    {error && <Alert severity="error" sx={{ mt: 2 }}>{error}</Alert>}
    {result && <CardSection title="Project scan results"><Stack direction="row" gap={1} flexWrap="wrap" sx={{ mb: 2 }}><Chip label={`${result.total_files} files scanned`} /><Chip label={`${result.total_findings} findings`} color={result.total_findings ? 'warning' : 'success'} /><Chip label={`${result.scan_time_ms.toFixed(0)} ms`} /></Stack>{result.results.map(file => <Paper key={file.file_name} variant="outlined" sx={{ p: 1.5, mb: 1 }}><Typography fontWeight={600}>{file.file_name}</Typography>{file.error ? <Alert severity="error" sx={{ mt: 1 }}>{file.error}</Alert> : <Typography variant="body2" color="text.secondary">{file.findings?.length || 0} findings · {file.language}</Typography>}</Paper>)}</CardSection>}
  </Box>
}

function CardSection({ title, action, children }: { title: string; action?: ReactNode; children: ReactNode }) {
  return <Paper sx={{ p: 2, mt: 2 }}><Box display="flex" justifyContent="space-between" alignItems="center" sx={{ mb: 1 }}><Typography variant="subtitle1" fontWeight={600}>{title}</Typography>{action}</Box>{children}</Paper>
}
