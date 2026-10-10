import { useEffect, useState } from 'react'
import { Link as RouterLink, NavLink, Outlet } from 'react-router-dom'
import { Box, Button, Container, Divider, Stack, Typography } from '@mui/material'

import { LINE, RADIUS, SURFACE, TRACKING, TYPE } from '../design/tokens'
import Wordmark from './brand/Wordmark'

/**
 * Chrome for the public pages.
 *
 * Deliberately not the application shell: a marketing page with a dashboard
 * sidebar beside it reads as a prototype. The header is transparent over the
 * hero and gains a background once scrolled, which is what keeps the top of
 * the page feeling open.
 */

const NAV = [
  { label: 'Scan', to: '/scan' },
  { label: 'Dashboard', to: '/dashboard' },
  { label: 'Findings', to: '/findings' },
]

export default function MarketingLayout() {
  const [scrolled, setScrolled] = useState(false)

  useEffect(() => {
    const onScroll = () => setScrolled(window.scrollY > 12)
    onScroll()
    window.addEventListener('scroll', onScroll, { passive: true })
    return () => window.removeEventListener('scroll', onScroll)
  }, [])

  return (
    <Box sx={{ minHeight: '100vh', display: 'flex', flexDirection: 'column' }}>
      <Box
        component="header"
        sx={{
          position: 'sticky',
          top: 0,
          zIndex: 20,
          borderBottom: `1px solid ${scrolled ? LINE.base : 'transparent'}`,
          backgroundColor: scrolled ? 'rgba(10,15,28,.78)' : 'transparent',
          backdropFilter: scrolled ? 'saturate(180%) blur(14px)' : 'none',
          transition: 'background-color .28s, border-color .28s, backdrop-filter .28s',
        }}
      >
        <Container maxWidth="lg">
          <Stack direction="row" alignItems="center" justifyContent="space-between" sx={{ height: 68 }}>
            <RouterLink to="/" style={{ textDecoration: 'none', display: 'flex' }} aria-label="SecureCode home">
              <Wordmark />
            </RouterLink>

            <Stack direction="row" spacing={0.5} alignItems="center" sx={{ display: { xs: 'none', sm: 'flex' } }}>
              {NAV.map(item => (
                <Box
                  key={item.to}
                  component={NavLink}
                  to={item.to}
                  sx={{
                    px: 1.5,
                    py: 0.75,
                    borderRadius: `${RADIUS.sm}px`,
                    fontSize: TYPE.small,
                    fontWeight: 600,
                    letterSpacing: TRACKING.body,
                    color: 'text.secondary',
                    textDecoration: 'none',
                    transition: 'color .18s, background-color .18s',
                    '&:hover': { color: 'text.primary', backgroundColor: 'rgba(255,255,255,.05)' },
                    '&.active': { color: 'text.primary' },
                  }}
                >
                  {item.label}
                </Box>
              ))}
              <Button component={RouterLink} to="/scan" variant="contained" sx={{ ml: 1.5 }}>
                Start scanning
              </Button>
            </Stack>

            <Button
              component={RouterLink}
              to="/scan"
              variant="contained"
              size="small"
              sx={{ display: { xs: 'inline-flex', sm: 'none' } }}
            >
              Scan
            </Button>
          </Stack>
        </Container>
      </Box>

      <Box component="main" sx={{ flex: 1 }}>
        <Outlet />
      </Box>

      <Box component="footer" sx={{ borderTop: `1px solid ${LINE.base}`, backgroundColor: SURFACE.plane }}>
        <Container maxWidth="lg" sx={{ py: 5 }}>
          <Stack
            direction={{ xs: 'column', sm: 'row' }}
            spacing={2}
            justifyContent="space-between"
            alignItems={{ sm: 'center' }}
          >
            <Wordmark />
            <Stack direction="row" spacing={2.5} flexWrap="wrap" useFlexGap>
              {NAV.map(item => (
                <Box
                  key={item.to}
                  component={RouterLink}
                  to={item.to}
                  sx={{
                    fontSize: TYPE.small,
                    color: 'text.secondary',
                    textDecoration: 'none',
                    '&:hover': { color: 'text.primary' },
                  }}
                >
                  {item.label}
                </Box>
              ))}
            </Stack>
          </Stack>
          <Divider sx={{ my: 3 }} />
          <Typography variant="caption" sx={{ color: 'text.disabled' }}>
            A static analysis tool. Results describe the code it was given and are not a
            guarantee that the code is free of vulnerabilities.
          </Typography>
        </Container>
      </Box>
    </Box>
  )
}
