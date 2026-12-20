import { Link as RouterLink } from 'react-router-dom'
import { Box, Button, Container, Stack, Typography } from '@mui/material'
import ArrowForwardRoundedIcon from '@mui/icons-material/ArrowForwardRounded'
import GitHubIcon from '@mui/icons-material/GitHub'
import { motion } from 'framer-motion'

import MotionBox from '../design/MotionBox'

import { heroVariants, inView, listVariants, itemVariants, revealVariants } from '../design/motion'
import { ACCENT, LINE, MONO_STACK, NUMERIC, RADIUS, SPACE, TRACKING, TYPE, WASH } from '../design/tokens'
import FlowDiagram from '../components/marketing/FlowDiagram'
import SectionLabel from '../components/marketing/SectionLabel'

/**
 * Product landing page.
 *
 * Written to describe what the scanner actually does. The engine traces
 * untrusted data from source to sink and suppresses flows a sanitiser
 * neutralises, so that is what the page says — there are no accuracy
 * percentages, no "AI-powered" claim and no customer logos, because none of
 * those would survive being checked.
 */

const CAPABILITIES = [
  {
    title: 'Argument position, not function name',
    body:
      'cursor.execute(query) and cursor.execute(sql, params) are the same call to '
      + 'a keyword search. Rules name the dangerous argument index, so a value '
      + 'bound as a parameter is silent and one concatenated into the statement '
      + 'is not. It is what separates a real fix from a cosmetic edit.',
  },
  {
    title: 'Source-to-sink tracing',
    body:
      'Untrusted input is followed through assignments, calls and string building '
      + 'until it reaches something dangerous. A finding names both ends of the '
      + 'path and every step between them.',
  },
  {
    title: 'Sanitisers are respected',
    body:
      'A flow that passes through a function which neutralises it is not reported. '
      + 'That is the difference between tracing data and matching a pattern — the '
      + 'parameterised query below stays silent.',
  },
  {
    title: 'Flows that cross files',
    body:
      'Function summaries record which parameters reach a sink, so a route in one '
      + 'module and the query helper it calls in another are one finding with the '
      + 'path across both. Where the caller cannot be seen, the flow is reported '
      + 'at reduced confidence rather than asserted.',
  },
  {
    title: 'Dependencies checked against OSV',
    body:
      'Pinned dependencies are matched against the public advisory database. '
      + 'Unpinned ones are reported as unchecked rather than counted as clean.',
  },
  {
    title: 'Secrets, with the value redacted',
    body:
      'Credentials committed to source are flagged by shape and entropy, and the '
      + 'evidence never contains the secret itself.',
  },
]

const LANGUAGES = ['Python', 'JavaScript', 'TypeScript', 'TSX']

/**
 * Figures from the project's own measurements, not marketing.
 *
 * Recall was measured by running the scanner over 39 real CVEs and checking
 * whether a finding landed in a file the official fix commit changed. The
 * false-positive figure is confirmed findings across 38 real project files.
 * The uncomfortable number is here on purpose: a page that prints 35.9% is
 * making a claim a reader can check, and one that prints "99% accurate" is
 * not.
 */
const MEASURED = [
  { value: '41', label: 'sink rules across 12 CWE classes' },
  { value: '39', label: 'real CVEs measured against' },
  { value: '35.9%', label: 'found a flaw in a file the official fix changed' },
  { value: '0', label: 'confirmed false positives on 38 real project files' },
  { value: '478', label: 'tests, all passing' },
]

export default function Landing() {
  return (
    <Box sx={{ overflowX: 'hidden' }}>
      {/* ---------------------------------------------------------- hero */}
      <Box
        component="section"
        sx={{
          position: 'relative',
          backgroundImage: WASH.hero,
          pt: { xs: 10, md: 16 },
          pb: { xs: 8, md: 12 },
        }}
      >
        <Container maxWidth="lg">
          <motion.div initial="initial" animate="animate" variants={listVariants}>
            <MotionBox variants={heroVariants} sx={{ mb: 2.5 }}>
              <SectionLabel>Static application security testing</SectionLabel>
            </MotionBox>

            <MotionBox
              variants={heroVariants}
              component="h1"
              sx={{
                m: 0,
                maxWidth: 960,
                fontSize: TYPE.display,
                fontWeight: 780,
                letterSpacing: TRACKING.display,
                lineHeight: 1.04,
              }}
            >
              Find the flaw,
              <Box
                component="span"
                sx={{
                  display: 'block',
                  background: `linear-gradient(96deg, ${ACCENT.primaryBright}, ${ACCENT.secondary})`,
                  WebkitBackgroundClip: 'text',
                  WebkitTextFillColor: 'transparent',
                  backgroundClip: 'text',
                }}
              >
                not the pattern.
              </Box>
            </MotionBox>

            <MotionBox
              variants={heroVariants}
              sx={{ mt: 3, maxWidth: 620, color: 'text.secondary', fontSize: '1.08rem', lineHeight: 1.65 }}
            >
              SecureCode traces untrusted data from where it enters your program to
              where it is used unsafely. It reports the path, not a keyword match —
              and stays quiet when a sanitiser already handles it.
            </MotionBox>

            <MotionBox variants={heroVariants} sx={{ mt: 4.5 }}>
              <Stack direction={{ xs: 'column', sm: 'row' }} spacing={1.5}>
                <Button
                  component={RouterLink}
                  to="/scan"
                  variant="contained"
                  size="large"
                  endIcon={<ArrowForwardRoundedIcon />}
                >
                  Scan your code
                </Button>
                <Button component={RouterLink} to="/dashboard" variant="outlined" size="large">
                  Open the dashboard
                </Button>
              </Stack>
            </MotionBox>

            <MotionBox variants={heroVariants} sx={{ mt: 4 }}>
              <Stack direction="row" spacing={1.25} flexWrap="wrap" useFlexGap alignItems="center">
                <Typography variant="caption" sx={{ color: 'text.disabled' }}>
                  Analyses
                </Typography>
                {LANGUAGES.map(language => (
                  <Box
                    key={language}
                    sx={{
                      px: 1.25,
                      py: 0.4,
                      borderRadius: RADIUS.pill,
                      border: `1px solid ${LINE.base}`,
                      fontSize: TYPE.micro,
                      fontWeight: 600,
                      color: 'text.secondary',
                    }}
                  >
                    {language}
                  </Box>
                ))}
              </Stack>
            </MotionBox>
          </motion.div>
        </Container>
      </Box>

      {/* ---------------------------------------------------- measured */}
      <Box
        component="section"
        sx={{ borderTop: `1px solid ${LINE.base}`, borderBottom: `1px solid ${LINE.base}` }}
      >
        <Container maxWidth="lg">
          <motion.div initial="initial" whileInView="animate" viewport={inView} variants={listVariants}>
            <Box
              sx={{
                display: 'grid',
                gridTemplateColumns: {
                  xs: 'repeat(2, 1fr)',
                  md: `repeat(${MEASURED.length}, 1fr)`,
                },
                // Hairlines between cells rather than around them, so the band
                // reads as one instrument panel instead of five cards.
                '& > *': {
                  py: { xs: 3, md: 4 },
                  px: { xs: 2, md: 2.5 },
                  borderRight: { md: `1px solid ${LINE.base}` },
                },
                '& > *:last-of-type': { borderRight: 'none' },
              }}
            >
              {MEASURED.map(metric => (
                <MotionBox key={metric.label} variants={itemVariants}>
                  <Typography
                    sx={{
                      ...NUMERIC,
                      fontFamily: MONO_STACK,
                      fontSize: { xs: '1.5rem', md: '1.8rem' },
                      fontWeight: 600,
                      letterSpacing: TRACKING.display,
                      lineHeight: 1,
                      color: ACCENT.primaryBright,
                    }}
                  >
                    {metric.value}
                  </Typography>
                  <Typography
                    variant="caption"
                    sx={{ display: 'block', mt: 1, color: 'text.disabled', lineHeight: 1.45 }}
                  >
                    {metric.label}
                  </Typography>
                </MotionBox>
              ))}
            </Box>
          </motion.div>
        </Container>
      </Box>

      {/* ------------------------------------------------- the mechanism */}
      <Container maxWidth="lg" component="section" sx={{ pt: { xs: 8, md: 12 }, pb: { xs: 8, md: 12 } }}>
        <motion.div initial="initial" whileInView="animate" viewport={inView} variants={revealVariants}>
          <SectionLabel>How a finding is produced</SectionLabel>
          <Typography variant="h2" sx={{ mt: 1.5, mb: 1.5, maxWidth: 740 }}>
            A path, traced step by step
          </Typography>
          <Typography sx={{ color: 'text.secondary', maxWidth: 640, mb: 5 }}>
            The same two lines appear in both snippets below. One is reported and one
            is not, and the difference is not textual.
          </Typography>
          <FlowDiagram />

          {/* A plain anchor, not a router link: the walkthrough is a static
              page served from public/, outside the single-page app. */}
          <Box sx={{ mt: 4 }}>
            <Button
              component="a"
              href="/walkthrough.html"
              variant="outlined"
              size="large"
              endIcon={<ArrowForwardRoundedIcon />}
            >
              Watch a real flow, step by step
            </Button>
            <Typography variant="caption" sx={{ display: 'block', mt: 1.5, color: 'text.disabled' }}>
              Six acts, animated from the engine&apos;s own output — including the
              measurement that did not improve.
            </Typography>
          </Box>
        </motion.div>
      </Container>

      {/* ----------------------------------------------- capability grid */}
      <Box component="section" sx={{ borderTop: `1px solid ${LINE.base}`, py: { xs: 8, md: 12 } }}>
        <Container maxWidth="lg">
          <motion.div initial="initial" whileInView="animate" viewport={inView} variants={revealVariants}>
            <SectionLabel>What it checks</SectionLabel>
            <Typography variant="h2" sx={{ mt: 1.5, mb: 5, maxWidth: 740 }}>
              Six checks, each answerable
            </Typography>
          </motion.div>

          <motion.div initial="initial" whileInView="animate" viewport={inView} variants={listVariants}>
            <Box
              sx={{
                display: 'grid',
                gap: `${SPACE.md}px`,
                gridTemplateColumns: { xs: '1fr', md: 'repeat(2, 1fr)' },
              }}
            >
              {CAPABILITIES.map((capability, index) => (
                <MotionBox
                  key={capability.title}
                  variants={itemVariants}
                  sx={{
                    p: { xs: 3, md: 3.5 },
                    borderRadius: `${RADIUS.lg}px`,
                    border: `1px solid ${LINE.base}`,
                    backgroundImage: WASH.card,
                    position: 'relative',
                    overflow: 'hidden',
                    transition: 'border-color .22s, transform .22s cubic-bezier(.22,1,.36,1)',
                    '&:hover': { borderColor: LINE.strong, transform: 'translateY(-3px)' },
                  }}
                >
                  <Typography
                    sx={{
                      ...NUMERIC,
                      fontFamily: MONO_STACK,
                      fontSize: TYPE.micro,
                      color: 'text.disabled',
                      mb: 1.25,
                    }}
                  >
                    {String(index + 1).padStart(2, '0')}
                  </Typography>
                  <Typography variant="h3" sx={{ mb: 1 }}>
                    {capability.title}
                  </Typography>
                  <Typography variant="body2" sx={{ color: 'text.secondary' }}>
                    {capability.body}
                  </Typography>
                </MotionBox>
              ))}
            </Box>
          </motion.div>
        </Container>
      </Box>

      {/* ------------------------------------------------------ honesty */}
      <Container maxWidth="lg" component="section" sx={{ py: { xs: 8, md: 12 } }}>
        <motion.div initial="initial" whileInView="animate" viewport={inView} variants={revealVariants}>
          <Box
            sx={{
              p: { xs: 3, md: 5 },
              borderRadius: `${RADIUS.xl}px`,
              border: `1px solid ${LINE.base}`,
              backgroundImage: WASH.card,
            }}
          >
            <SectionLabel>Limits</SectionLabel>
            <Typography variant="h2" sx={{ mt: 1.5, mb: 2, maxWidth: 700 }}>
              What it will not tell you
            </Typography>
            <Typography sx={{ color: 'text.secondary', maxWidth: 680, mb: 2.5 }}>
              A scanner that claims to find everything is lying about the ones it
              misses. Measured against 39 real CVEs, this one found a flaw in a file
              the official fix changed in just over a third of them. The binding
              limit is the sink catalogue: a weakness reached through a framework&apos;s
              own rendering path has no named call to match, and a bug in a weak
              validator has no data flow for any taint engine to follow.
            </Typography>
            <Typography sx={{ color: 'text.secondary', maxWidth: 680, mb: 2.5 }}>
              Four languages are supported; anything else is skipped and counted,
              never silently ignored. Where a flow begins in a caller that is not in
              scope, it is reported at reduced confidence rather than asserted.
            </Typography>
            <Typography sx={{ color: 'text.secondary', maxWidth: 680 }}>
              The parts that could fail quietly are the ones made loud. A file that
              will not parse is reported as not analysed. A language whose parser is
              missing voids the result entirely rather than passing the build. And
              dependency results say whether the advisory database was actually
              reached — if it was not, the scan says so instead of reporting a clean
              bill of health.
            </Typography>
          </Box>
        </motion.div>
      </Container>

      {/* --------------------------------------------------------- close */}
      <Box component="section" sx={{ borderTop: `1px solid ${LINE.base}`, py: { xs: 8, md: 11 } }}>
        <Container maxWidth="lg">
          <motion.div initial="initial" whileInView="animate" viewport={inView} variants={revealVariants}>
            <Stack
              direction={{ xs: 'column', md: 'row' }}
              spacing={3}
              alignItems={{ md: 'center' }}
              justifyContent="space-between"
            >
              <Box>
                <Typography variant="h2" sx={{ mb: 1 }}>
                  Point it at a repository
                </Typography>
                <Typography sx={{ color: 'text.secondary', maxWidth: 520 }}>
                  Paste a snippet, upload a file, or scan a public GitHub repository.
                  Nothing is installed and nothing is executed.
                </Typography>
              </Box>
              <Stack direction="row" spacing={1.5}>
                <Button component={RouterLink} to="/scan" variant="contained" size="large" endIcon={<ArrowForwardRoundedIcon />}>
                  Start a scan
                </Button>
                <Button component={RouterLink} to="/scan" variant="outlined" size="large" startIcon={<GitHubIcon />}>
                  From GitHub
                </Button>
              </Stack>
            </Stack>
          </motion.div>
        </Container>
      </Box>
    </Box>
  )
}
