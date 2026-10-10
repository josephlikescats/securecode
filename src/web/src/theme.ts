import { createTheme } from '@mui/material'

import {
  ACCENT,
  CHROME,
  ELEVATION,
  FONT_STACK,
  INK,
  LINE,
  MONO_STACK,
  NUMERIC,
  RADIUS,
  SURFACE,
  TRACKING,
  TYPE,
  WASH,
} from './design/tokens'

/**
 * Application theme.
 *
 * Surfaces match the values the chart palette was validated against
 * (see src/viz/tokens.ts) -- contrast results are only meaningful against
 * the surface a mark actually renders on, so the two must not drift apart.
 * Everything else is built from src/design/tokens.ts.
 */
export const theme = createTheme({
  palette: {
    mode: 'dark',
    primary: {
      main: ACCENT.primary,
      light: ACCENT.primaryBright,
      dark: ACCENT.primaryDeep,
    },
    secondary: { main: ACCENT.secondary },
    error: { main: '#d03b3b' },
    warning: { main: '#fab219' },
    success: { main: '#0ca30c' },
    info: { main: '#3987e5' },
    background: { default: SURFACE.plane, paper: SURFACE.card },
    text: { primary: INK.primary, secondary: INK.secondary, disabled: INK.muted },
    divider: CHROME.border,
  },
  typography: {
    fontFamily: FONT_STACK,
    h1: { fontSize: TYPE.h1, fontWeight: 760, letterSpacing: TRACKING.display, lineHeight: 1.08 },
    h2: { fontSize: TYPE.h2, fontWeight: 740, letterSpacing: TRACKING.heading, lineHeight: 1.16 },
    h3: { fontSize: TYPE.h3, fontWeight: 700, letterSpacing: TRACKING.heading, lineHeight: 1.25 },
    h4: { fontWeight: 720, letterSpacing: TRACKING.heading },
    h5: { fontWeight: 700, letterSpacing: TRACKING.heading },
    h6: { fontWeight: 680, letterSpacing: TRACKING.heading },
    subtitle1: { fontWeight: 600, letterSpacing: TRACKING.body },
    subtitle2: { fontWeight: 600, letterSpacing: TRACKING.body },
    body1: { fontSize: TYPE.body, lineHeight: 1.62, letterSpacing: TRACKING.body },
    body2: { fontSize: TYPE.small, lineHeight: 1.58, letterSpacing: TRACKING.body },
    caption: { fontSize: TYPE.micro, letterSpacing: TRACKING.body },
    overline: {
      fontSize: TYPE.micro,
      fontWeight: 650,
      letterSpacing: TRACKING.caps,
      textTransform: 'uppercase',
    },
    button: { textTransform: 'none', fontWeight: 620, letterSpacing: TRACKING.body },
  },
  shape: { borderRadius: RADIUS.md },
  components: {
    MuiCssBaseline: {
      styleOverrides: {
        ':root': { colorScheme: 'dark' },
        body: {
          backgroundColor: SURFACE.plane,
          // A faint plane wash; no texture, nothing that competes with marks.
          backgroundImage: WASH.plane,
          backgroundAttachment: 'fixed',
          WebkitFontSmoothing: 'antialiased',
          MozOsxFontSmoothing: 'grayscale',
          textRendering: 'optimizeLegibility',
        },
        // Figures must not jitter as they tick.
        '.tnum': NUMERIC,
        'code, pre, kbd, samp': { fontFamily: MONO_STACK },
        '::selection': { background: 'rgba(99,102,241,.32)' },
        'a:focus-visible, button:focus-visible, [tabindex]:focus-visible': {
          outline: `2px solid ${ACCENT.primaryBright}`,
          outlineOffset: 2,
          borderRadius: RADIUS.sm,
        },
        '*::-webkit-scrollbar': { width: 10, height: 10 },
        '*::-webkit-scrollbar-thumb': {
          background: 'rgba(255,255,255,.14)',
          borderRadius: 8,
          border: '2px solid transparent',
          backgroundClip: 'content-box',
        },
        '*::-webkit-scrollbar-thumb:hover': {
          background: 'rgba(255,255,255,.24)',
          backgroundClip: 'content-box',
        },
        '@media (prefers-reduced-motion: reduce)': {
          '*': {
            animationDuration: '.01ms !important',
            transitionDuration: '.01ms !important',
            scrollBehavior: 'auto !important',
          },
        },
      },
    },
    MuiButton: {
      defaultProps: { disableElevation: true },
      styleOverrides: {
        root: {
          borderRadius: RADIUS.sm + 2,
          paddingInline: 18,
          paddingBlock: 8,
          transition: 'transform .18s cubic-bezier(.22,1,.36,1), box-shadow .18s, background-color .18s',
          '&:active': { transform: 'translateY(1px)' },
        },
        sizeLarge: { paddingInline: 26, paddingBlock: 12, fontSize: '0.96rem' },
        containedPrimary: {
          boxShadow: ELEVATION.glow,
          '&:hover': { boxShadow: '0 14px 38px -10px rgba(99,102,241,.58)' },
        },
        outlined: {
          borderColor: LINE.strong,
          '&:hover': { borderColor: 'rgba(255,255,255,.3)', background: 'rgba(255,255,255,.04)' },
        },
      },
    },
    MuiCard: {
      styleOverrides: {
        root: {
          backgroundImage: WASH.card,
          border: `1px solid ${LINE.base}`,
          borderRadius: RADIUS.lg,
          boxShadow: ELEVATION.card,
        },
      },
    },
    MuiPaper: { styleOverrides: { root: { backgroundImage: 'none' } } },
    MuiChip: {
      styleOverrides: {
        root: { borderRadius: RADIUS.sm, fontWeight: 620, letterSpacing: TRACKING.body },
        outlined: { borderColor: LINE.base },
        sizeSmall: { height: 23, fontSize: TYPE.micro },
      },
    },
    MuiTooltip: {
      styleOverrides: {
        tooltip: {
          backgroundColor: SURFACE.raised,
          border: `1px solid ${LINE.base}`,
          fontSize: 12.5,
          padding: '7px 11px',
          borderRadius: RADIUS.sm,
          boxShadow: ELEVATION.raised,
        },
      },
    },
    MuiTextField: { defaultProps: { size: 'small' } },
    MuiOutlinedInput: {
      styleOverrides: {
        root: {
          backgroundColor: 'rgba(255,255,255,.03)',
          borderRadius: RADIUS.sm + 2,
          '& fieldset': { borderColor: LINE.base },
          '&:hover fieldset': { borderColor: LINE.strong },
        },
      },
    },
    MuiLinearProgress: {
      styleOverrides: { root: { borderRadius: RADIUS.pill, height: 6 } },
    },
    MuiAlert: {
      styleOverrides: { root: { borderRadius: RADIUS.md, border: `1px solid ${LINE.base}` } },
    },
    MuiDivider: { styleOverrides: { root: { borderColor: LINE.base } } },
  },
})

export default theme
