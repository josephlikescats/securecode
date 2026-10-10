import { Box, Stack, Typography } from '@mui/material'
import CheckCircleRoundedIcon from '@mui/icons-material/CheckCircleRounded'
import ReportProblemRoundedIcon from '@mui/icons-material/ReportProblemRounded'
import { motion } from 'framer-motion'

import { inView, itemVariants, listVariants } from '../../design/motion'
import { LINE, MONO_STACK, RADIUS, SURFACE, TRACKING, TYPE, WASH } from '../../design/tokens'

/**
 * Two snippets the engine genuinely treats differently.
 *
 * Both reach `cursor.execute`. The first concatenates request data into SQL and
 * is reported; the second passes it through `int()` and binds a parameter, and
 * the engine suppresses it. These are not illustrations invented for the page —
 * they are the same shapes exercised in tests/test_taint_python.py, which is
 * why the page can claim the distinction without overstating it.
 */

type Line = { text: string; role?: 'source' | 'step' | 'sink' | 'guard' }

const VULNERABLE: Line[] = [
  { text: '@app.route("/user")' },
  { text: 'def get_user():' },
  { text: '    uid = request.args.get("id")', role: 'source' },
  { text: '    sql = "SELECT * FROM users WHERE id=" + uid', role: 'step' },
  { text: '    return cursor.execute(sql)', role: 'sink' },
]

const SAFE: Line[] = [
  { text: '@app.route("/user")' },
  { text: 'def get_user():' },
  { text: '    uid = int(request.args.get("id"))', role: 'guard' },
  { text: '    sql = "SELECT * FROM users WHERE id=?"' },
  { text: '    return cursor.execute(sql, (uid,))', role: 'sink' },
]

const ROLE_STYLE: Record<string, { bg: string; bar: string; label: string }> = {
  source: { bg: 'rgba(250,178,25,.12)', bar: '#fab219', label: 'source' },
  step: { bg: 'rgba(250,178,25,.07)', bar: 'rgba(250,178,25,.45)', label: 'propagates' },
  sink: { bg: 'rgba(208,59,59,.14)', bar: '#d03b3b', label: 'sink' },
  guard: { bg: 'rgba(12,163,12,.13)', bar: '#0ca30c', label: 'sanitised' },
}

function CodePanel({
  lines,
  verdict,
  reported,
  caption,
}: {
  lines: Line[]
  verdict: string
  reported: boolean
  caption: string
}) {
  return (
    <Box
      sx={{
        borderRadius: `${RADIUS.lg}px`,
        border: `1px solid ${LINE.base}`,
        backgroundImage: WASH.card,
        backgroundColor: SURFACE.card,
        overflow: 'hidden',
        display: 'flex',
        flexDirection: 'column',
      }}
    >
      <Stack
        direction="row"
        alignItems="center"
        justifyContent="space-between"
        sx={{ px: 2, py: 1.25, borderBottom: `1px solid ${LINE.base}` }}
      >
        <Typography
          sx={{ fontFamily: MONO_STACK, fontSize: TYPE.micro, color: 'text.disabled' }}
        >
          app.py
        </Typography>
        <Stack direction="row" spacing={0.75} alignItems="center">
          {reported ? (
            <ReportProblemRoundedIcon sx={{ fontSize: 15, color: '#d03b3b' }} />
          ) : (
            <CheckCircleRoundedIcon sx={{ fontSize: 15, color: '#0ca30c' }} />
          )}
          <Typography
            sx={{
              fontSize: TYPE.micro,
              fontWeight: 650,
              letterSpacing: TRACKING.caps,
              textTransform: 'uppercase',
              color: reported ? '#e98080' : '#6fcf6f',
            }}
          >
            {verdict}
          </Typography>
        </Stack>
      </Stack>

      <Box sx={{ py: 1.5, flex: 1 }}>
        {lines.map((line, index) => {
          const style = line.role ? ROLE_STYLE[line.role] : undefined
          return (
            <Box
              key={index}
              sx={{
                display: 'flex',
                alignItems: 'stretch',
                position: 'relative',
                backgroundColor: style?.bg ?? 'transparent',
              }}
            >
              <Box
                aria-hidden
                sx={{ width: 3, flexShrink: 0, backgroundColor: style?.bar ?? 'transparent' }}
              />
              <Box
                aria-hidden
                sx={{
                  width: 34,
                  flexShrink: 0,
                  textAlign: 'right',
                  pr: 1.25,
                  fontFamily: MONO_STACK,
                  fontSize: '0.72rem',
                  lineHeight: '1.75rem',
                  color: 'text.disabled',
                  userSelect: 'none',
                }}
              >
                {index + 1}
              </Box>
              <Box
                component="code"
                sx={{
                  flex: 1,
                  fontFamily: MONO_STACK,
                  fontSize: '0.775rem',
                  lineHeight: '1.75rem',
                  whiteSpace: 'pre',
                  overflowX: 'auto',
                  color: style ? 'text.primary' : 'text.secondary',
                  pr: 1,
                }}
              >
                {line.text}
              </Box>
              {style && (
                <Box
                  sx={{
                    alignSelf: 'center',
                    mr: 1.25,
                    px: 0.9,
                    py: 0.15,
                    borderRadius: `${RADIUS.sm}px`,
                    border: `1px solid ${LINE.base}`,
                    fontSize: '0.66rem',
                    fontWeight: 650,
                    letterSpacing: TRACKING.caps,
                    textTransform: 'uppercase',
                    color: 'text.secondary',
                    whiteSpace: 'nowrap',
                    display: { xs: 'none', sm: 'block' },
                  }}
                >
                  {style.label}
                </Box>
              )}
            </Box>
          )
        })}
      </Box>

      <Typography
        variant="body2"
        sx={{ px: 2, py: 1.75, borderTop: `1px solid ${LINE.base}`, color: 'text.secondary' }}
      >
        {caption}
      </Typography>
    </Box>
  )
}

export default function FlowDiagram() {
  return (
    <motion.div initial="initial" whileInView="animate" viewport={inView} variants={listVariants}>
      <Box
        sx={{
          display: 'grid',
          gap: 2,
          gridTemplateColumns: { xs: '1fr', md: 'repeat(2, 1fr)' },
          alignItems: 'stretch',
        }}
      >
        <motion.div variants={itemVariants} style={{ display: 'flex' }}>
          <Box sx={{ flex: 1, display: 'flex' }}>
            <CodePanel
              lines={VULNERABLE}
              verdict="Reported · CWE-89"
              reported
              caption="Request data reaches the query unmodified, so the path is reported with both
                       ends and the step between them."
            />
          </Box>
        </motion.div>
        <motion.div variants={itemVariants} style={{ display: 'flex' }}>
          <Box sx={{ flex: 1, display: 'flex' }}>
            <CodePanel
              lines={SAFE}
              verdict="Not reported"
              reported={false}
              caption="The same source and the same sink — but the value is coerced and bound as a
                       parameter, so the flow is suppressed rather than flagged."
            />
          </Box>
        </motion.div>
      </Box>
    </motion.div>
  )
}
