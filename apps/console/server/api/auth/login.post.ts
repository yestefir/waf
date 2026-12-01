import { readBody } from 'h3'
import { consoleSession, requireSameOrigin } from '../../utils/session'
import { verifyCredentials, type WafCredentials } from '../../utils/waf'

const attempts = new Map<string, { count: number; started: number }>()

export default defineEventHandler(async (event) => {
  requireSameOrigin(event)
  const remote = getRequestIP(event) || 'unknown'
  const now = Date.now()
  const current = attempts.get(remote)
  if (current && now - current.started < 60_000 && current.count >= 10) {
    throw createError({ statusCode: 429, statusMessage: 'Too many login attempts' })
  }
  if (!current || now - current.started >= 60_000) attempts.set(remote, { count: 1, started: now })
  else current.count += 1
  if (attempts.size > 10_000) {
    for (const [ip, attempt] of attempts) {
      if (now - attempt.started >= 60_000) attempts.delete(ip)
    }
  }

  const body = await readBody<Partial<WafCredentials>>(event)
  const accessKey = body?.accessKey
  const secretKey = body?.secretKey
  if (
    typeof accessKey !== 'string' ||
    !/^[A-Za-z0-9_-]{16,128}$/.test(accessKey) ||
    typeof secretKey !== 'string' ||
    secretKey.length < 32 ||
    secretKey.length > 256 ||
    /\s/.test(secretKey)
  ) {
    throw createError({ statusCode: 401, statusMessage: 'Invalid credentials' })
  }

  const credentials = { accessKey, secretKey }
  try {
    await verifyCredentials(credentials)
  } catch {
    throw createError({ statusCode: 401, statusMessage: 'Invalid credentials or WAF API unavailable' })
  }

  const session = await consoleSession(event)
  await session.update(credentials)
  setResponseHeader(event, 'Cache-Control', 'no-store')
  return { authenticated: true }
})
