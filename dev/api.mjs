// Calls the management API with a signed request.
//   node dev/api.mjs GET /v1/config
//   node dev/api.mjs PUT /internal/config/draft '{"sites":[...]}'
//   node dev/api.mjs PUT /internal/config/draft @sites.json
import { createHash, createHmac, randomBytes } from 'node:crypto'
import { readFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

const [method, path, rawBody = ''] = process.argv.slice(2)
if (!method || !path) {
  console.error('usage: node dev/api.mjs METHOD /path [json | @file]')
  process.exit(2)
}
const keys = JSON.parse(readFileSync(join(dirname(fileURLToPath(import.meta.url)), '.state', 'keys.json'), 'utf8'))
const body = rawBody.startsWith('@') ? readFileSync(rawBody.slice(1), 'utf8') : rawBody
const base = process.env.WAF_API_URL || `http://127.0.0.1:${9090 + Number(process.env.DEV_PORT_OFFSET || 0)}`
const stamp = Math.floor(Date.now() / 1000).toString()
const nonce = randomBytes(16).toString('hex')
const digest = createHash('sha256').update(body).digest('hex')
const signature = createHmac('sha256', keys.secretKey).update(`${method}\n${path}\n${stamp}\n${nonce}\n${digest}`).digest('hex')
const response = await fetch(base + path, {
  method,
  body: body || undefined,
  headers: {
    Authorization: `WAF-HMAC-SHA256 Credential=${keys.accessKey}, Signature=${signature}`,
    'X-WAF-Date': stamp,
    'X-WAF-Nonce': nonce,
    'X-WAF-Content-SHA256': digest,
    'Content-Type': 'application/json',
  },
})
const text = await response.text()
console.log(response.status)
try { console.log(JSON.stringify(JSON.parse(text), null, 2)) } catch { console.log(text) }
