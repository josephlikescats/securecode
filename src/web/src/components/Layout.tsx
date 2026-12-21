import { useMemo, useState } from 'react'
import { Outlet, useLocation, useNavigate } from 'react-router-dom'
import {
  Alert,
  AppBar,
  Box,
  Button,
  CircularProgress,
  Dialog,
  DialogActions,
  DialogContent,
  DialogTitle,
  Drawer,
  IconButton,
  List,
  ListItem,
  ListItemButton,
  ListItemIcon,
  ListItemText,
  Snackbar,
  Stack,
  TextField,
  Toolbar,
  Tooltip,
  Typography,
  useMediaQuery,
  useTheme,
} from '@mui/material'
import {
  DashboardOutlined,
  TravelExploreOutlined,
  BugReportOutlined,
  SettingsOutlined,
  MenuOutlined,
  GitHub,
  ShieldOutlined,
} from '@mui/icons-material'
import { AnimatePresence, motion, useReducedMotion } from 'framer-motion'
import axios from '../api/client'
import { parseRepoUrl } from '../utils/parseRepoUrl'
import { CHROME, INK, SURFACE } from '../viz/tokens'

const DRAWER_WIDTH = 248

const MENU = [
  { text: 'Dashboard', path: '/', icon: <DashboardOutlined /> },
  { text: 'Scan code', path: '/scan', icon: <TravelExploreOutlined /> },
  { text: 'Findings', path: '/findings', icon: <BugReportOutlined /> },
  { text: 'Settings', path: '/settings', icon: <SettingsOutlined /> },
]

export default function Layout() {
  const navigate = useNavigate()
  const location = useLocation()
  const theme = useTheme()
  const reduceMotion = useReducedMotion()
  const isDesktop = useMediaQuery(theme.breakpoints.up('md'))

  const [mobileOpen, setMobileOpen] = useState(false)
  const [quickOpen, setQuickOpen] = useState(false)
  const [repoUrl, setRepoUrl] = useState('')
  const [scanning, setScanning] = useState(false)
  const parsedRepo = useMemo(() => parseRepoUrl(repoUrl), [repoUrl])
  const [snack, setSnack] = useState<{ open: boolean; message: string; severity: 'info' | 'error' }>({
    open: false,
    message: '',
    severity: 'info',
  })

  const navigation = (
    <Box sx={{ px: 1.5, py: 2 }}>
      <Stack direction="row" alignItems="center" gap={1.25} sx={{ px: 1.5, mb: 3 }}>
        <Box
          sx={{
            width: 34,
            height: 34,
            borderRadius: 2,
            display: 'grid',
            placeItems: 'center',
            background: 'linear-gradient(135deg, #6366f1, #22d3ee)',
            color: '#07101f',
          }}
        >
          <ShieldOutlined sx={{ fontSize: 19 }} />
        </Box>
        <Box>
          <Typography sx={{ fontWeight: 700, fontSize: 15, lineHeight: 1.1 }}>SecureCode</Typography>
          <Typography sx={{ fontSize: 11.5, color: INK.muted }}>DevSecOps scanner</Typography>
        </Box>
      </Stack>

      <List disablePadding>
        {MENU.map((item) => {
          const active = location.pathname === item.path
          return (
            <ListItem key={item.path} disablePadding sx={{ mb: 0.5 }}>
              <ListItemButton
                selected={active}
                onClick={() => {
                  navigate(item.path)
                  setMobileOpen(false)
                }}
                sx={{
                  borderRadius: 2,
                  minHeight: 44,
                  position: 'relative',
                  color: active ? INK.primary : INK.secondary,
                  '&.Mui-selected': { bgcolor: 'rgba(99,102,241,.14)' },
                  '&.Mui-selected:hover': { bgcolor: 'rgba(99,102,241,.2)' },
                }}
              >
                {/* The active marker slides between items rather than blinking. */}
                {active && (
                  <motion.span
                    layoutId={reduceMotion ? undefined : 'nav-active'}
                    style={{
                      position: 'absolute',
                      left: 0,
                      top: 10,
                      bottom: 10,
                      width: 3,
                      borderRadius: 2,
                      background: 'linear-gradient(#6366f1, #22d3ee)',
                    }}
                  />
                )}
                <ListItemIcon sx={{ minWidth: 36, color: 'inherit', '& svg': { fontSize: 19 } }}>
                  {item.icon}
                </ListItemIcon>
                <ListItemText
                  primary={item.text}
                  primaryTypographyProps={{ fontSize: 14, fontWeight: active ? 700 : 500 }}
                />
              </ListItemButton>
            </ListItem>
          )
        })}
      </List>

      <Button
        onClick={() => setQuickOpen(true)}
        startIcon={<GitHub sx={{ fontSize: 18 }} />}
        fullWidth
        sx={{
          mt: 2,
          justifyContent: 'flex-start',
          color: INK.secondary,
          border: `1px dashed ${CHROME.border}`,
          minHeight: 44,
          '&:hover': { color: INK.primary, borderColor: 'rgba(255,255,255,.22)' },
        }}
      >
        Scan a repository
      </Button>
    </Box>
  )

  const runGithubScan = async () => {
    if (!parsedRepo.ok) return
    setScanning(true)
    try {
      const { data } = await axios.post('/api/v1/scan/github', {
        owner: parsedRepo.owner,
        repo: parsedRepo.repo,
      })
      setSnack({
        open: true,
        severity: 'info',
        message: `Scan complete: ${data.total_findings} findings across ${data.files_scanned} files.`,
      })
      setQuickOpen(false)
    } catch (error) {
      const detail =
        (error as { response?: { data?: { detail?: string } }; message?: string })?.response?.data?.detail ??
        (error as Error).message
      setSnack({ open: true, severity: 'error', message: `Scan failed: ${detail}` })
    } finally {
      setScanning(false)
    }
  }

  return (
    <Box sx={{ display: 'flex', minHeight: '100vh' }}>
      {!isDesktop && (
        <AppBar
          position="fixed"
          elevation={0}
          sx={{
            bgcolor: 'rgba(10,15,28,.82)',
            backdropFilter: 'blur(12px)',
            borderBottom: `1px solid ${CHROME.border}`,
          }}
        >
          <Toolbar sx={{ minHeight: 60 }}>
            <IconButton edge="start" onClick={() => setMobileOpen(true)} aria-label="Open navigation" sx={{ mr: 1.5 }}>
              <MenuOutlined />
            </IconButton>
            <Typography sx={{ fontWeight: 700 }}>SecureCode</Typography>
          </Toolbar>
        </AppBar>
      )}

      <Drawer
        variant={isDesktop ? 'permanent' : 'temporary'}
        open={isDesktop || mobileOpen}
        onClose={() => setMobileOpen(false)}
        ModalProps={{ keepMounted: true }}
        sx={{
          width: isDesktop ? DRAWER_WIDTH : 0,
          flexShrink: 0,
          '& .MuiDrawer-paper': {
            width: DRAWER_WIDTH,
            boxSizing: 'border-box',
            bgcolor: SURFACE.card,
            borderRight: `1px solid ${CHROME.border}`,
            backgroundImage: 'none',
          },
        }}
      >
        {navigation}
      </Drawer>

      <Box
        component="main"
        sx={{
          flexGrow: 1,
          minWidth: 0,
          // 16px side gutter at phone width, no horizontal page scroll.
          px: { xs: 2, sm: 3 },
          py: { xs: 2, sm: 3 },
          pt: { xs: 10, md: 3 },
        }}
      >
        <AnimatePresence mode="wait">
          <motion.div
            key={location.pathname}
            initial={reduceMotion ? false : { opacity: 0, y: 8 }}
            animate={{ opacity: 1, y: 0 }}
            exit={reduceMotion ? undefined : { opacity: 0, y: -6 }}
            transition={{ duration: 0.25, ease: 'easeOut' }}
          >
            <Outlet />
          </motion.div>
        </AnimatePresence>
      </Box>

      <Dialog open={quickOpen} onClose={() => setQuickOpen(false)} fullWidth maxWidth="xs">
        <DialogTitle sx={{ fontWeight: 700 }}>Scan a GitHub repository</DialogTitle>
        <DialogContent>
          <Typography sx={{ fontSize: 13, color: INK.muted, mb: 2.5 }}>
            The repository is cloned, analysed, and discarded. Only public repositories work without a
            configured token.
          </Typography>
          <TextField
            label="Repository URL"
            value={repoUrl}
            onChange={(e) => setRepoUrl(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === 'Enter' && !scanning && parsedRepo.ok) runGithubScan()
            }}
            error={repoUrl.trim().length > 0 && !parsedRepo.ok}
            helperText={
              repoUrl.trim().length > 0 && !parsedRepo.ok
                ? parsedRepo.reason
                : parsedRepo.ok
                  ? `${parsedRepo.owner}/${parsedRepo.repo}`
                  : ' '
            }
            spellCheck={false}
            fullWidth
            autoFocus
            placeholder="https://github.com/octocat/Hello-World"
          />
        </DialogContent>
        <DialogActions sx={{ px: 3, pb: 2.5 }}>
          <Button onClick={() => setQuickOpen(false)} color="inherit">
            Cancel
          </Button>
          <Tooltip title={parsedRepo.ok ? '' : 'Paste a GitHub repository URL'}>
            <span>
              <Button
                variant="contained"
                onClick={runGithubScan}
                disabled={scanning || !parsedRepo.ok}
                sx={{ minWidth: 118 }}
              >
                {scanning ? <CircularProgress size={18} color="inherit" /> : 'Start scan'}
              </Button>
            </span>
          </Tooltip>
        </DialogActions>
      </Dialog>

      <Snackbar
        open={snack.open}
        autoHideDuration={6000}
        onClose={() => setSnack((s) => ({ ...s, open: false }))}
        anchorOrigin={{ vertical: 'bottom', horizontal: 'center' }}
      >
        <Alert severity={snack.severity} onClose={() => setSnack((s) => ({ ...s, open: false }))} sx={{ width: '100%' }}>
          {snack.message}
        </Alert>
      </Snackbar>
    </Box>
  )
}
