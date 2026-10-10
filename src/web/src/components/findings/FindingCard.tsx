import { useState } from 'react'
import { Box, Button, Chip, Collapse, IconButton, Stack, Tooltip, Typography } from '@mui/material'
import ContentCopyRoundedIcon from '@mui/icons-material/ContentCopyRounded'
import ExpandMoreRoundedIcon from '@mui/icons-material/ExpandMoreRounded'
import AutoFixHighRoundedIcon from '@mui/icons-material/AutoFixHighRounded'

import { LINE, MONO_STACK, RADIUS, TRACKING, TYPE, WASH } from '../../design/tokens'
import { SeverityChip } from '../viz/Primitives'
import { TaintFlow } from '../viz/TaintFlow'
import type { FlowStep } from '../viz/TaintFlow'

/**
 * One finding, collapsed to a single readable row until asked for more.
 *
 * The previous results view printed the title, the full description, the
 * category, the line, the CWE and the remediation text for every finding at
 * once, in a flat list. Twenty findings produced a wall that was impossible
 * to scan, which is the "cluttered" complaint: nothing was wrong with the
 * data, the page simply had no hierarchy.
 *
 * So the row carries only what is needed to triage -- severity, what it is,
 * where it is. The path and the fix are one click away, and only one finding
 * is usually open at a time.
 */

export interface FindingLike {
  id: string
  title: string
  description: string
  severity: string
  category?: string
  cwe_id?: string | null
  file_path?: string | null
  line_number?: number | null
  language?: string | null
  flow?: FlowStep[]
  code_snippet?: string | null
}

export interface FixLike {
  kind: 'rewrite' | 'guarded' | 'advisory'
  title: string
  rationale: string
  diff?: string
  original_snippet?: string
  fixed_snippet?: string
  confidence?: number
  requires_import?: string | null
  references?: string[]
}

const KIND_LABEL: Record<string, { text: string; tone: string }> = {
  rewrite: { text: 'Ready to apply', tone: '#0ca30c' },
  guarded: { text: 'Needs a value from you', tone: '#fab219' },
  advisory: { text: 'Manual change', tone: '#8b93a7' },
}

function DiffBlock({ diff }: { diff: string }) {
  const [copied, setCopied] = useState(false)
  const lines = diff.split('\n').filter(line => !line.startsWith('@@'))

  const copy = async () => {
    try {
      await navigator.clipboard.writeText(diff)
      setCopied(true)
      window.setTimeout(() => setCopied(false), 1600)
    } catch {
      /* clipboard can be blocked; the diff is still selectable */
    }
  }

  return (
    <Box
      sx={{
        position: 'relative',
        borderRadius: `${RADIUS.md}px`,
        border: `1px solid ${LINE.base}`,
        overflow: 'hidden',
        backgroundColor: 'rgba(0,0,0,.22)',
      }}
    >
      <Tooltip title={copied ? 'Copied' : 'Copy diff'}>
        <IconButton
          size="small"
          onClick={copy}
          sx={{ position: 'absolute', top: 6, right: 6, zIndex: 1 }}
        >
          <ContentCopyRoundedIcon sx={{ fontSize: 15 }} />
        </IconButton>
      </Tooltip>
      <Box sx={{ py: 1, overflowX: 'auto' }}>
        {lines.map((line, index) => {
          const added = line.startsWith('+') && !line.startsWith('+++')
          const removed = line.startsWith('-') && !line.startsWith('---')
          const header = line.startsWith('---') || line.startsWith('+++')
          if (header) return null
          return (
            <Box
              key={index}
              sx={{
                px: 1.75,
                fontFamily: MONO_STACK,
                fontSize: '0.74rem',
                lineHeight: '1.5rem',
                whiteSpace: 'pre',
                color: added ? '#9ae6a4' : removed ? '#f0a0a0' : 'text.secondary',
                backgroundColor: added
                  ? 'rgba(12,163,12,.12)'
                  : removed
                    ? 'rgba(208,59,59,.12)'
                    : 'transparent',
              }}
            >
              {line || ' '}
            </Box>
          )
        })}
      </Box>
    </Box>
  )
}

export default function FindingCard({
  finding,
  fix,
  defaultOpen = false,
}: {
  finding: FindingLike
  fix?: FixLike
  defaultOpen?: boolean
}) {
  const [open, setOpen] = useState(defaultOpen)
  const where = finding.file_path
    ? finding.line_number
      ? `${finding.file_path}:${finding.line_number}`
      : finding.file_path
    : null
  const kind = fix ? KIND_LABEL[fix.kind] : undefined

  return (
    <Box
      sx={{
        borderRadius: `${RADIUS.lg}px`,
        border: `1px solid ${LINE.base}`,
        backgroundImage: WASH.card,
        transition: 'border-color .2s',
        '&:hover': { borderColor: LINE.strong },
      }}
    >
      {/* -------- the row: severity, what, where ------------------- */}
      <Box
        role="button"
        tabIndex={0}
        onClick={() => setOpen(value => !value)}
        onKeyDown={event => {
          if (event.key === 'Enter' || event.key === ' ') {
            event.preventDefault()
            setOpen(value => !value)
          }
        }}
        sx={{
          p: 2,
          display: 'flex',
          alignItems: 'center',
          gap: 1.75,
          cursor: 'pointer',
          userSelect: 'none',
        }}
      >
        <SeverityChip severity={finding.severity} />

        <Box sx={{ minWidth: 0, flex: 1 }}>
          <Typography sx={{ fontWeight: 660, lineHeight: 1.35 }}>{finding.title}</Typography>
          {where && (
            <Typography
              sx={{
                fontFamily: MONO_STACK,
                fontSize: TYPE.micro,
                color: 'text.disabled',
                mt: 0.3,
                overflow: 'hidden',
                textOverflow: 'ellipsis',
                whiteSpace: 'nowrap',
              }}
            >
              {where}
            </Typography>
          )}
        </Box>

        <Stack direction="row" spacing={0.75} alignItems="center" sx={{ flexShrink: 0 }}>
          {finding.cwe_id && (
            <Chip
              size="small"
              variant="outlined"
              label={finding.cwe_id}
              sx={{ display: { xs: 'none', sm: 'inline-flex' } }}
            />
          )}
          {kind && (
            <Chip
              size="small"
              icon={<AutoFixHighRoundedIcon sx={{ fontSize: 14 }} />}
              label={kind.text}
              sx={{
                display: { xs: 'none', md: 'inline-flex' },
                color: kind.tone,
                borderColor: LINE.base,
                backgroundColor: 'transparent',
                border: `1px solid ${LINE.base}`,
                '& .MuiChip-icon': { color: kind.tone },
              }}
            />
          )}
          <ExpandMoreRoundedIcon
            sx={{
              fontSize: 20,
              color: 'text.disabled',
              transform: open ? 'rotate(180deg)' : 'none',
              transition: 'transform .22s cubic-bezier(.22,1,.36,1)',
            }}
          />
        </Stack>
      </Box>

      {/* -------- the detail ---------------------------------------- */}
      <Collapse in={open} unmountOnExit>
        <Box sx={{ px: 2, pb: 2.25, pt: 0 }}>
          <Typography variant="body2" sx={{ color: 'text.secondary', mb: 2.25 }}>
            {finding.description}
          </Typography>

          {finding.flow && finding.flow.length > 0 && (
            <Box sx={{ mb: 2.5 }}>
              <Typography
                sx={{
                  fontSize: TYPE.micro,
                  fontWeight: 650,
                  letterSpacing: TRACKING.caps,
                  textTransform: 'uppercase',
                  color: 'text.disabled',
                  mb: 1,
                }}
              >
                Path
              </Typography>
              <TaintFlow steps={finding.flow} file={finding.file_path} />
            </Box>
          )}

          {fix && (
            <Box>
              <Stack
                direction="row"
                alignItems="center"
                justifyContent="space-between"
                sx={{ mb: 1 }}
              >
                <Typography
                  sx={{
                    fontSize: TYPE.micro,
                    fontWeight: 650,
                    letterSpacing: TRACKING.caps,
                    textTransform: 'uppercase',
                    color: 'text.disabled',
                  }}
                >
                  Suggested fix
                </Typography>
                {typeof fix.confidence === 'number' && fix.confidence > 0 && (
                  <Typography sx={{ fontSize: TYPE.micro, color: 'text.disabled' }}>
                    confidence {Math.round(fix.confidence * 100)}%
                  </Typography>
                )}
              </Stack>

              <Typography sx={{ fontWeight: 640, mb: 0.75 }}>{fix.title}</Typography>
              <Typography variant="body2" sx={{ color: 'text.secondary', mb: 1.75 }}>
                {fix.rationale}
              </Typography>

              {fix.requires_import && (
                <Chip
                  size="small"
                  variant="outlined"
                  label={`adds: import ${fix.requires_import}`}
                  sx={{ mb: 1.5, fontFamily: MONO_STACK }}
                />
              )}

              {fix.diff ? (
                <DiffBlock diff={fix.diff} />
              ) : (
                <Box
                  sx={{
                    p: 1.5,
                    borderRadius: `${RADIUS.md}px`,
                    border: `1px dashed ${LINE.base}`,
                  }}
                >
                  <Typography variant="body2" sx={{ color: 'text.disabled' }}>
                    No automatic edit is offered for this shape — the change above has to
                    be made by hand.
                  </Typography>
                </Box>
              )}

              {fix.references && fix.references.length > 0 && (
                <Stack direction="row" spacing={1} sx={{ mt: 1.5 }} flexWrap="wrap" useFlexGap>
                  {fix.references.filter(Boolean).map(reference => (
                    <Button
                      key={reference}
                      size="small"
                      href={reference}
                      target="_blank"
                      rel="noreferrer noopener"
                      sx={{ fontSize: TYPE.micro, color: 'text.secondary' }}
                    >
                      Reference ↗
                    </Button>
                  ))}
                </Stack>
              )}
            </Box>
          )}
        </Box>
      </Collapse>
    </Box>
  )
}
