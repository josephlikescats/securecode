import { Box, Stack, Typography } from '@mui/material'

import { ACCENT, TRACKING } from '../../design/tokens'

/**
 * The product mark.
 *
 * One component so the glyph, the weight and the tracking are identical in the
 * marketing header, the application sidebar and the footer. A wordmark that is
 * re-typed at each use site is the most common place a product looks homemade.
 */
export default function Wordmark({ compact = false }: { compact?: boolean }) {
  return (
    <Stack direction="row" spacing={1.25} alignItems="center">
      <Box
        aria-hidden
        sx={{
          width: 28,
          height: 28,
          flexShrink: 0,
          borderRadius: '8px',
          display: 'grid',
          placeItems: 'center',
          background: `linear-gradient(135deg, ${ACCENT.primaryBright}, ${ACCENT.secondary})`,
        }}
      >
        <Box
          component="svg"
          viewBox="0 0 24 24"
          sx={{ width: 17, height: 17, display: 'block' }}
          fill="none"
          stroke="#0a0f1c"
          strokeWidth={2.4}
          strokeLinecap="round"
          strokeLinejoin="round"
        >
          <path d="M12 3l7 2.6v5.9c0 4.2-2.9 7.9-7 9-4.1-1.1-7-4.8-7-9V5.6z" />
          <path d="M9.2 12.1l2 2 3.6-4" />
        </Box>
      </Box>
      {!compact && (
        <Typography
          component="span"
          sx={{
            fontSize: '1.02rem',
            fontWeight: 720,
            letterSpacing: TRACKING.heading,
            color: 'text.primary',
            whiteSpace: 'nowrap',
          }}
        >
          SecureCode
        </Typography>
      )}
    </Stack>
  )
}
