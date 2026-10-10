import { useEffect } from 'react'
import { useLocation } from 'react-router-dom'

/**
 * Reset scroll position on navigation.
 *
 * A router keeps the scroll offset between routes by default, so moving from
 * the bottom of the landing page to the dashboard lands halfway down it. The
 * jump is instant rather than smooth: an animated scroll competes with the
 * page's own enter transition and reads as lag.
 */
export default function ScrollToTop() {
  const { pathname } = useLocation()
  useEffect(() => {
    window.scrollTo({ top: 0, left: 0, behavior: 'auto' })
  }, [pathname])
  return null
}
