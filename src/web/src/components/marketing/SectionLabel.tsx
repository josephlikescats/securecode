import type { ReactNode } from 'react'
import { Box } from '@mui/material'

import { ACCENT, TRACKING, TYPE } from '../../design/tokens'

/**
 * The small capitalised label that opens a section.
 *
 * A shared component rather than a repeated sx block, so the eyebrow above
 * every section has identical tracking, size and the same accent dot. These
 * are exactly the details that drift when each page styles its own.
 */
export default function SectionLabel({ children }: { children: ReactNode }) {
  return (
    <Box
      sx={{
        display: 'inline-flex',
        alignItems: 'center',
        gap: 1,
        fontSize: TYPE.micro,
        fontWeight: 650,
        letterSpacing: TRACKING.caps,
        textTransform: 'uppercase',
        color: 'text.disabled',
      }}
    >
      <Box
        aria-hidden
        sx={{
          width: 6,
          height: 6,
          borderRadius: '50%',
          background: `linear-gradient(135deg, ${ACCENT.primaryBright}, ${ACCENT.secondary})`,
          flexShrink: 0,
        }}
      />
      {children}
    </Box>
  )
}
