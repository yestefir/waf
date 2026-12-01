#!/usr/bin/env node
// Signed client for the Webxtra management API (Node.js 18 or newer, no dependencies).
//
// usage: node waf-api.mjs METHOD PATH [JSON_BODY]
// Environment: WAF_ACCESS_KEY, WAF_SECRET_KEY, WAF_API_URL (default http://127.0.0.1:9090).
import { createHash, createHmac, randomBytes } from 'node:crypto'

/** Send one signed request. `path` includes the query string, already percent-encoded. */
export async function call(method, path, body = '', { baseUrl, accessKey, secretKey }) {
  method = method.toUpperCase()
  const url = new URL(path, baseUrl)
  const timestamp = Math.floor(Date.now() / 1000).toString()
  const nonce = randomBytes(16).toString('hex')
  const bodyHash = createHash('sha256').update(body).digest('hex')
  // Sign exactly what is sent: the URL object may re-encode the given path.
  const canonical = [method, url.pathname + url.search, timestamp, nonce, bodyHash].join('\n')
  const signature = createHmac('sha256', secretKey).update(canonical).digest('hex')
  const response = await fetch(url, {
    method,
    redirect: 'error',
    signal: AbortSignal.timeout(10_000),
    headers: {
      Authorization: `WAF-HMAC-SHA256 Credential=${accessKey}, Signature=${signature}`,
      'X-WAF-Date': timestamp,
      'X-WAF-Nonce': nonce,
      'X-WAF-Content-SHA256': bodyHash,
      ...(body ? { 'Content-Type': 'application/json' } : {}),
    },
    body: body || undefined,
  })
  return { status: response.status, text: await response.text() }
}

const [method, path, body] = process.argv.slice(2)
const { WAF_ACCESS_KEY, WAF_SECRET_KEY, WAF_API_URL = 'http://127.0.0.1:9090' } = process.env
if (!method || !path?.startsWith('/') || !WAF_ACCESS_KEY || !WAF_SECRET_KEY) {
  console.error('usage: WAF_ACCESS_KEY=... WAF_SECRET_KEY=... node waf-api.mjs METHOD PATH [JSON_BODY]')
  process.exitCode = 2
} else {
  const { status, text } = await call(method, path, body, {
    baseUrl: WAF_API_URL,
    accessKey: WAF_ACCESS_KEY,
    secretKey: WAF_SECRET_KEY,
  })
  console.error(`HTTP ${status}`)
  console.log(text)
  process.exitCode = status < 400 ? 0 : 1
}
