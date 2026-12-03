import { consoleSession, requireSameOrigin } from '../../utils/session'
import { sessionCredentials, wafCall, type WafMethod } from '../../utils/waf'

// The console talks to the management API only through these routes.
const routes: Record<string, Partial<Record<WafMethod, string>>> = {
  'config': { GET: '/v1/config' },
  'config/tls': { GET: '/v1/config/tls' },
  'config/revisions': { GET: '/v1/config/revisions' },
  'config/revision': { GET: '/v1/config/revision' },
  'config/pages': { GET: '/v1/config/pages' },
  'config/page': { GET: '/v1/config/page', PUT: '/internal/config/page', DELETE: '/internal/config/page' },
  'config/validate': { POST: '/internal/config/validate' },
  'config/draft': { PUT: '/internal/config/draft', DELETE: '/internal/config/draft' },
  'config/publish': { POST: '/internal/config/publish' },
  'config/rollback': { POST: '/internal/config/rollback' },
  'challenge/sites': { GET: '/v1/challenge/sites', PUT: '/internal/challenge/sites' },
  'maintenance': { GET: '/v1/maintenance', PUT: '/internal/maintenance' },
}

export default defineEventHandler(async (event) => {
  const method = event.method.toUpperCase() as WafMethod
  const key = (event.context.params?.path ?? '').replace(/\/+$/, '')
  const target = routes[key]?.[method]
  if (!target) throw createError({ statusCode: 404, statusMessage: 'Unknown management route' })
  if (method !== 'GET') requireSameOrigin(event)

  const session = await consoleSession(event)
  const credentials = sessionCredentials(session.data)
  if (!credentials) throw createError({ statusCode: 401, statusMessage: 'Not authenticated' })

  let body = ''
  if (method === 'PUT' || method === 'POST') {
    const raw = await readRawBody(event, 'utf8')
    if (typeof raw !== 'string' || raw.length > 1024 * 1024) {
      throw createError({ statusCode: 413, statusMessage: 'Request body too large' })
    }
    body = raw
  }
  const query = new URLSearchParams(getQuery(event) as Record<string, string>).toString()
  const { status, text } = await wafCall(credentials, method, query && (method === 'GET' || method === 'DELETE') ? `${target}?${query}` : target, body)
  setResponseHeader(event, 'Cache-Control', 'no-store')
  setResponseStatus(event, status)
  setResponseHeader(event, 'Content-Type', 'application/json; charset=utf-8')
  return text
})
