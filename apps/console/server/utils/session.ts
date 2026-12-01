import { useSession, type H3Event } from 'h3'

export async function consoleSession(event: H3Event) {
  const config = useRuntimeConfig(event)
  if (typeof config.sessionPassword !== 'string' || config.sessionPassword.length < 32) {
    throw createError({ statusCode: 500, statusMessage: 'Console session secret is not configured' })
  }
  return useSession(event, {
    name: 'waf_console_session',
    password: config.sessionPassword,
    cookie: {
      httpOnly: true,
      secure: process.env.NODE_ENV === 'production',
      sameSite: 'strict',
      path: '/',
    },
    maxAge: 8 * 60 * 60,
    idleTimeout: 30 * 60,
  })
}

export function requireSameOrigin(event: H3Event) {
  const origin = getHeader(event, 'origin')
  const host = getHeader(event, 'host')
  if (!origin || !host) throw createError({ statusCode: 403, statusMessage: 'Same-origin request required' })
  try {
    if (new URL(origin).host.toLowerCase() !== host.toLowerCase()) {
      throw createError({ statusCode: 403, statusMessage: 'Same-origin request required' })
    }
  } catch {
    throw createError({ statusCode: 403, statusMessage: 'Same-origin request required' })
  }
  const fetchSite = getHeader(event, 'sec-fetch-site')
  if (fetchSite && fetchSite !== 'same-origin' && fetchSite !== 'none') {
    throw createError({ statusCode: 403, statusMessage: 'Cross-origin request denied' })
  }
}
