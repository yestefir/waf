// A small site to put behind the WAF while developing. It echoes what it
// receives, so you can see the headers and paths the WAF forwards.
import { createServer } from 'node:http'

const port = Number(process.env.DUMMY_PORT || 3100)

const page = (title, body) => `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>${title}</title>
<style>body{font:16px system-ui;max-width:42rem;margin:3rem auto;padding:0 1rem}code,pre{background:#f2f2f2;padding:.1rem .3rem;border-radius:4px}pre{padding:1rem;overflow:auto}</style>
</head><body><h1>${title}</h1>${body}
<p><a href="/">Home</a> · <a href="/search?q=hello">Search</a> · <a href="/echo">Echo</a> · <a href="/slow">Slow</a> · <a href="/login">Login</a></p></body></html>`

const escape = (value) => String(value).replace(/[&<>"']/g, (c) => `&#${c.charCodeAt(0)};`)

createServer(async (req, res) => {
  const url = new URL(req.url, 'http://dummy')
  const chunks = []
  for await (const chunk of req) chunks.push(chunk)
  const body = Buffer.concat(chunks).toString('utf8')
  const send = (status, type, text) => {
    res.writeHead(status, { 'content-type': type })
    res.end(text)
  }

  if (url.pathname === '/health') return send(200, 'text/plain', 'ok\n')
  if (url.pathname === '/slow') {
    return setTimeout(() => send(200, 'text/html; charset=utf-8', page('Slow page', '<p>Answered after two seconds.</p>')), 2000)
  }
  if (url.pathname === '/echo' || url.pathname === '/api/echo') {
    const info = { method: req.method, url: req.url, headers: req.headers, body }
    if (url.pathname === '/api/echo') return send(200, 'application/json', JSON.stringify(info, null, 2))
    return send(200, 'text/html; charset=utf-8', page('Echo', `<pre>${escape(JSON.stringify(info, null, 2))}</pre>`))
  }
  if (url.pathname === '/search') {
    // The query is reflected without encoding on purpose: the WAF should stop XSS probes.
    return send(200, 'text/html; charset=utf-8', page('Search', `<p>Results for <b>${url.searchParams.get('q') ?? ''}</b></p>`))
  }
  if (url.pathname === '/login') {
    const form = '<form method="post"><input name="user" placeholder="user"> <input name="password" type="password"> <button>Sign in</button></form>'
    return send(200, 'text/html; charset=utf-8', page('Login', req.method === 'POST' ? `<p>Received: <code>${escape(body)}</code></p>${form}` : form))
  }
  return send(200, 'text/html; charset=utf-8', page('Dummy site', `<p>This page comes from the upstream behind the WAF.</p>
<p>Try an attack: <a href="/search?q=%3Cscript%3Ealert(1)%3C/script%3E">XSS</a>, <a href="/search?q=1%27+union+select+1,2--">SQL injection</a>, <a href="/echo?f=../../etc/passwd">path traversal</a>.</p>`))
}).listen(port, '127.0.0.1', () => console.log(`dummy site on http://127.0.0.1:${port}`))
