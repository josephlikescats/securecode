import { useState } from 'react'
import { Alert, Box, Button, Card, CardContent, Divider, Stack, TextField, Typography } from '@mui/material'
import { setApiBaseUrl } from '../api/client'

export default function SettingsPage() {
  const [apiUrl, setApiUrl] = useState(window.localStorage.getItem('securecode.apiUrl') || 'http://127.0.0.1:8000')
  const [saved, setSaved] = useState(false)

  const save = () => {
    setApiBaseUrl(apiUrl)
    setSaved(true)
  }

  return <Box maxWidth={760}>
    <Typography variant="h4" fontWeight={700} sx={{ mb: 1 }}>Workspace settings</Typography>
    <Typography color="text.secondary" sx={{ mb: 3 }}>Browser-local settings that affect this dashboard session.</Typography>
    {saved && <Alert severity="success" sx={{ mb: 3 }} onClose={() => setSaved(false)}>API connection updated.</Alert>}
    <Card><CardContent>
      <Typography variant="h6">API connection</Typography>
      <Typography variant="body2" color="text.secondary" sx={{ mt: .5, mb: 2 }}>Set the FastAPI base URL used by scans. This value is stored only in this browser.</Typography>
      <TextField fullWidth label="API URL" value={apiUrl} onChange={event => { setApiUrl(event.target.value); setSaved(false) }} helperText="Example: http://127.0.0.1:8000" />
      <Stack direction="row" justifyContent="flex-end" sx={{ mt: 2 }}><Button variant="contained" onClick={save} disabled={!apiUrl.trim()}>Save connection</Button></Stack>
      <Divider sx={{ my: 3 }} />
      <Typography variant="h6">Server-managed options</Typography>
      <Typography variant="body2" color="text.secondary" sx={{ mt: .5 }}>Model usage, GitHub access, CORS origins, logging, and feature flags are configured on the server through environment variables. See `.env.example` for supported options.</Typography>
    </CardContent></Card>
  </Box>
}
