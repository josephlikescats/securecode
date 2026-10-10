import { Link as RouterLink } from 'react-router-dom'
import { Box, Button, Container, Stack, Typography } from '@mui/material'

import { MONO_STACK, TYPE, WASH } from '../design/tokens'
import Wordmark from '../components/brand/Wordmark'

/** A 404 that still looks like the product rather than the browser's default. */
export default function NotFound() {
  return (
    <Box sx={{ minHeight: '100vh', display: 'grid', placeItems: 'center', backgroundImage: WASH.hero }}>
      <Container maxWidth="sm">
        <Stack spacing={3} alignItems="flex-start">
          <Wordmark />
          <Typography sx={{ fontFamily: MONO_STACK, fontSize: TYPE.micro, color: 'text.disabled' }}>
            404
          </Typography>
          <Typography variant="h1" sx={{ m: 0 }}>
            No such page
          </Typography>
          <Typography sx={{ color: 'text.secondary' }}>
            The link may be out of date. The scanner and your findings are still where
            you left them.
          </Typography>
          <Stack direction="row" spacing={1.5}>
            <Button component={RouterLink} to="/" variant="contained">
              Back to the start
            </Button>
            <Button component={RouterLink} to="/dashboard" variant="outlined">
              Open the dashboard
            </Button>
          </Stack>
        </Stack>
      </Container>
    </Box>
  )
}
