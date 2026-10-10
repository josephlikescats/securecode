import { BrowserRouter, Route, Routes } from 'react-router-dom'
import { CssBaseline, ThemeProvider } from '@mui/material'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'

import Dashboard from './pages/Dashboard'
import FindingsPage from './pages/FindingsPage'
import Landing from './pages/Landing'
import NotFound from './pages/NotFound'
import ScanPage from './pages/ScanPage'
import SettingsPage from './pages/SettingsPage'
import Layout from './components/Layout'
import MarketingLayout from './components/MarketingLayout'
import ScrollToTop from './components/ScrollToTop'
import theme from './theme'

const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      // Hold the previous render while refetching rather than flashing a
      // skeleton; the dashboard fades it instead of unmounting it.
      staleTime: 5_000,
      refetchOnWindowFocus: false,
      retry: 1,
    },
  },
})

/**
 * Two shells, deliberately.
 *
 * `/` is a public page and gets marketing chrome. Everything that operates on
 * a scan gets the application shell. Putting the dashboard sidebar beside a
 * hero is the fastest way to make a product look like a class project, so the
 * two never share chrome — only tokens, motion and the wordmark.
 */
export default function App() {
  return (
    <QueryClientProvider client={queryClient}>
      <ThemeProvider theme={theme}>
        <CssBaseline />
        <BrowserRouter>
          <ScrollToTop />
          <Routes>
            <Route element={<MarketingLayout />}>
              <Route path="/" element={<Landing />} />
            </Route>
            <Route element={<Layout />}>
              <Route path="/dashboard" element={<Dashboard />} />
              <Route path="/scan" element={<ScanPage />} />
              <Route path="/findings" element={<FindingsPage />} />
              <Route path="/settings" element={<SettingsPage />} />
            </Route>
            <Route path="*" element={<NotFound />} />
          </Routes>
        </BrowserRouter>
      </ThemeProvider>
    </QueryClientProvider>
  )
}
