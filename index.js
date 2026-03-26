/**
 * ADT Portal Auth Worker
 * Protects /adt-portal with HTTP Basic Auth before WordPress login loads.
 * Runs at Cloudflare edge — cannot be bypassed by origin server.
 */

// Staff credentials — change password after first deploy
const CREDENTIALS = {
  'adt-staff': 'ADT@Portal2026!'
}

const REALM = 'ADT Staff Portal — Authorized Personnel Only'

addEventListener('fetch', event => {
  event.respondWith(handleRequest(event.request))
})

async function handleRequest(request) {
  const url = new URL(request.url)

  // Only intercept /adt-portal paths
  if (!url.pathname.startsWith('/adt-portal')) {
    return fetch(request)
  }

  const auth = request.headers.get('Authorization') || ''

  if (!auth || !isValid(auth)) {
    return new Response('401 Unauthorized — ADT Staff Portal', {
      status: 401,
      headers: {
        'WWW-Authenticate': `Basic realm="${REALM}"`,
        'Content-Type': 'text/plain',
        'Cache-Control': 'no-store',
      }
    })
  }

  // Auth passed — forward to origin
  return fetch(request)
}

function isValid(authHeader) {
  const [scheme, encoded] = authHeader.split(' ')
  if (!encoded || scheme.toLowerCase() !== 'basic') return false
  try {
    const decoded = atob(encoded)
    const sep = decoded.indexOf(':')
    const user = decoded.substring(0, sep)
    const pass = decoded.substring(sep + 1)
    const valid = CREDENTIALS[user]
    return valid !== undefined && pass === valid
  } catch {
    return false
  }
}
