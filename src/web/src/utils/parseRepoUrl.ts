/**
 * Turn whatever a user pastes into the owner/repo pair the scan API wants.
 *
 * The API validates `owner` against ^[A-Za-z0-9-]+$ and `repo` against
 * ^[A-Za-z0-9_.-]+$, so anything this accepts must already satisfy those:
 * a bad value rejected here produces a readable message instead of a 422.
 */

const OWNER = /^[A-Za-z0-9-]{1,39}$/
const REPO = /^[A-Za-z0-9_.-]{1,100}$/
const GITHUB_HOSTS = new Set(['github.com', 'www.github.com'])

export type RepoParse =
  | { ok: true; owner: string; repo: string }
  | { ok: false; reason: string }

export function parseRepoUrl(input: string): RepoParse {
  let rest = input.trim()
  if (!rest) return { ok: false, reason: 'Paste a GitHub repository URL' }

  // https://, http://, git://, ssh:// — the scheme tells us nothing we need.
  rest = rest.replace(/^[A-Za-z][A-Za-z0-9+.-]*:\/\//, '')
  // git@github.com:owner/repo — drop the user, then make the scp-style
  // host:path separator look like a path so one split handles both forms.
  rest = rest.replace(/^[^@/]+@/, '')
  rest = rest.replace(/^([^/:]+):/, '$1/')
  rest = rest.split(/[?#]/)[0]

  const parts = rest.split('/').filter(Boolean)

  // A dotted first segment is a host: owners cannot contain dots.
  if (parts.length > 0 && parts[0].includes('.')) {
    const host = parts.shift() as string
    if (!GITHUB_HOSTS.has(host.toLowerCase())) {
      return { ok: false, reason: 'Only github.com repositories can be scanned' }
    }
  }

  if (parts.length < 2) {
    return { ok: false, reason: 'That URL has no owner and repository in it' }
  }

  const owner = parts[0]
  const repo = parts[1].replace(/\.git$/i, '')

  if (!OWNER.test(owner)) return { ok: false, reason: `"${owner}" is not a valid owner name` }
  if (!REPO.test(repo)) return { ok: false, reason: `"${repo}" is not a valid repository name` }

  return { ok: true, owner, repo }
}
