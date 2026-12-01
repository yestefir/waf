import { createHash, createHmac, randomBytes } from 'node:crypto'

export type WafCredentials = { accessKey: string; secretKey: string }
export type Overview = {
  stats: Record<string, unknown>
  readiness: Record<string, unknown>
  events: unknown[]
  rules: Record<string, unknown>
  rateLimit: Record<string, unknown>
}

const hex = (value: Buffer) => value.toString('hex')

export type WafMethod = 'GET' | 'PUT' | 'POST' | 'DELETE'

/** Sends one signed request to the management API and returns what it answered. */
export async function wafCall(
  credentials: WafCredentials,
  method: WafMethod,
  path: string,
  body = '',
): Promise<{ status: number; text: string }> {
  const config = useRuntimeConfig()
  const base = new URL(config.wafApiUrl)
  if (!['http:', 'https:'].includes(base.protocol)) {
    throw createError({ statusCode: 500, statusMessage: 'Invalid internal WAF API URL' })
  }
  const url = new URL(path, base)
  if (url.origin !== base.origin || !(url.pathname.startsWith('/v1/') || url.pathname.startsWith('/internal/'))) {
    throw createError({ statusCode: 500, statusMessage: 'Invalid WAF API target' })
  }
  const timestamp = Math.floor(Date.now() / 1000).toString()
  const nonce = hex(randomBytes(16))
  const bodyHash = hex(createHash('sha256').update(body).digest())
  const canonical = `${method}
${url.pathname}${url.search}
${timestamp}
${nonce}
${bodyHash}`
  const signature = createHmac('sha256', credentials.secretKey).update(canonical).digest('hex')
  const controller = new AbortController()
  const timeout = setTimeout(() => controller.abort(), 15000)
  try {
    const response = await fetch(url, {
      method,
      body: body === '' ? undefined : body,
      redirect: 'error',
      cache: 'no-store',
      signal: controller.signal,
      headers: {
        Authorization: `WAF-HMAC-SHA256 Credential=${credentials.accessKey}, Signature=${signature}`,
        'X-WAF-Date': timestamp,
        'X-WAF-Nonce': nonce,
        'X-WAF-Content-SHA256': bodyHash,
        ...(body === '' ? {} : { 'Content-Type': 'application/json' }),
      },
    })
    return { status: response.status, text: await response.text() }
  } finally {
    clearTimeout(timeout)
  }
}

export async function wafRequest<T>(credentials: WafCredentials, path: string): Promise<T> {
  const { status, text } = await wafCall(credentials, 'GET', path)
  if (status < 200 || status >= 300) throw createError({ statusCode: status, statusMessage: 'WAF API request failed' })
  try {
    return JSON.parse(text) as T
  } catch {
    throw createError({ statusCode: 502, statusMessage: 'WAF API returned invalid JSON' })
  }
}

export async function loadOverview(credentials: WafCredentials): Promise<Overview> {
  const [stats, readiness, events, rules, rateLimit] = await Promise.all([
    wafRequest<Record<string, unknown>>(credentials, '/v1/stats'),
    wafRequest<Record<string, unknown>>(credentials, '/v1/readyz'),
    wafRequest<unknown[]>(credentials, '/v1/events?limit=8'),
    wafRequest<Record<string, unknown>>(credentials, '/v1/rules/status'),
    wafRequest<Record<string, unknown>>(credentials, '/v1/rate-limit'),
  ])
  return { stats, readiness, events, rules, rateLimit }
}

export async function verifyCredentials(credentials: WafCredentials): Promise<void> {
  await wafRequest(credentials, '/v1/auth/verify')
}

export function sessionCredentials(value: unknown): WafCredentials | null {
  if (!value || typeof value !== 'object') return null
  const data = value as Record<string, unknown>
  if (typeof data.accessKey !== 'string' || typeof data.secretKey !== 'string') return null
  return { accessKey: data.accessKey, secretKey: data.secretKey }
}
