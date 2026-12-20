/**
 * Copy the scanner walkthrough into public/ so the app can serve it.
 *
 * The page lives at demo/visualiser/index.html because it is also opened
 * directly from a file:// URL, with no server and no build step -- which is
 * the form that survives a demo on a strange machine. Serving it from the app
 * as well would mean two copies of a 700-line file drifting apart, so this
 * copies it at predev and prebuild instead. The copy is generated and is not
 * committed; demo/visualiser/index.html is the one to edit.
 */
import { copyFileSync, mkdirSync } from 'node:fs'
import { dirname, resolve } from 'node:path'
import { fileURLToPath } from 'node:url'

const here = dirname(fileURLToPath(import.meta.url))
const source = resolve(here, '../../../demo/visualiser/index.html')
const target = resolve(here, '../public/walkthrough.html')

try {
  mkdirSync(dirname(target), { recursive: true })
  copyFileSync(source, target)
  console.log('walkthrough: copied to public/walkthrough.html')
} catch (error) {
  // Not fatal. A missing walkthrough costs one link on the landing page; it
  // must never be the reason a build or a dev server fails to start.
  console.warn(`walkthrough: not copied (${error.message})`)
}
