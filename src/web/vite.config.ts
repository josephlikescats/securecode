import { defineConfig } from 'vite'
import react from '@vitejs/plugin-react'
import path from 'path'

export default defineConfig({
  plugins: [react()],
  resolve: {
    alias: {
      '@': path.resolve(__dirname, './src'),
    },
  },
  server: {
    port: 3000,
    proxy: {
      '/api': {
        target: 'http://localhost:8000',
        changeOrigin: true,
      },
    },
  },
  build: {
    rollupOptions: {
      output: {
        // Split the vendor code so a change to app code does not invalidate
        // the whole bundle, and so the heavy, route-specific libraries are
        // not in the critical path. Grouped by update cadence and by which
        // routes need them, not one chunk per package.
        manualChunks(id) {
          if (!id.includes('node_modules')) return
          if (id.includes('@mui/x-data-grid')) return 'datagrid'
          if (id.includes('recharts') || id.includes('d3-')) return 'charts'
          if (id.includes('framer-motion')) return 'motion'
          if (id.includes('@mui/') || id.includes('@emotion/')) return 'mui'
          // React and everything React itself pulls in. scheduler, react-is
          // and @remix-run/router must land here too: leaving them in
          // 'vendor' makes the react chunk import from vendor while vendor
          // imports from react, which rollup reports as a circular chunk.
          if (
            id.includes('/react/') ||
            id.includes('/react-dom/') ||
            id.includes('/scheduler/') ||
            id.includes('/react-is/') ||
            id.includes('use-sync-external-store') ||
            id.includes('@remix-run/') ||
            id.includes('react-router')
          ) {
            return 'react'
          }
          return 'vendor'
        },
      },
    },
    // The default 500 kB warning fires on chunks we have deliberately sized;
    // raised just enough that it still warns on a real regression.
    chunkSizeWarningLimit: 700,
  },
})