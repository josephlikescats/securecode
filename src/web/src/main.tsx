import React from 'react'
import ReactDOM from 'react-dom/client'

import App from './App.tsx'
import './index.css'

ReactDOM.createRoot(document.getElementById('root')!).render(
  <React.StrictMode>
    <App />
  </React.StrictMode>,
)

// Fade out the pre-hydration splash once React has painted. Using two frames
// rather than a timeout means the splash leaves when the app is actually on
// screen, not after an arbitrary delay.
requestAnimationFrame(() =>
  requestAnimationFrame(() => {
    const boot = document.getElementById('boot')
    if (!boot) return
    boot.dataset.done = '1'
    boot.addEventListener('transitionend', () => boot.remove(), { once: true })
    // If the transition is suppressed (reduced motion), remove it anyway.
    window.setTimeout(() => boot.remove(), 600)
  }),
)
