// Starts the dummy site, the WAF and the console for local development.
//   node dev/dev.mjs            build if needed and run everything
//   node dev/dev.mjs --no-console
// Stop with Ctrl+C. Keys and the data directory live in dev/.state (ignored by git).
import { spawn, spawnSync } from 'node:child_process'
import { randomBytes } from 'node:crypto'
import { existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'

const here = dirname(fileURLToPath(import.meta.url))
const root = dirname(here)
const engine = join(root, 'apps', 'engine')
const consoleDir = join(root, 'apps', 'console')
const state = join(here, '.state')
const withConsole = !process.argv.includes('--no-console')
const exe = process.platform === 'win32' ? '.exe' : ''
// Set CARGO_TARGET_DIR to build somewhere other than apps/engine/target.
const targetDir = process.env.CARGO_TARGET_DIR || join(engine, 'target')

mkdirSync(state, { recursive: true })
const keyFile = join(state, 'keys.json')
if (!existsSync(keyFile)) {
  writeFileSync(keyFile, JSON.stringify({
    accessKey: randomBytes(12).toString('hex'),
    secretKey: randomBytes(24).toString('hex'),
    sessionPassword: randomBytes(24).toString('hex'),
    challengeSecret: randomBytes(24).toString('hex'),
    assertionSecret: randomBytes(24).toString('hex'),
  }, null, 2))
}
const keys = JSON.parse(readFileSync(keyFile, 'utf8'))

console.log('Building the WAF (first build takes a few minutes)...')
const build = spawnSync('cargo build --locked --bin waf', { cwd: engine, stdio: 'inherit', shell: true })
if (build.status !== 0) process.exit(build.status ?? 1)
if (withConsole && !existsSync(join(consoleDir, 'node_modules'))) {
  console.log('Installing console dependencies...')
  if (spawnSync('npm ci', { cwd: consoleDir, stdio: 'inherit', shell: true }).status !== 0) process.exit(1)
}

const env = {
  ...process.env,
  WAF_ACCESS_KEY: keys.accessKey,
  WAF_SECRET_KEY: keys.secretKey,
  WAF_CHALLENGE_SECRET: keys.challengeSecret,
  WAF_ASSERTION_SECRET: keys.assertionSecret ?? 'dev-assertion-secret-0123456789abcdef',
  NUXT_WAF_API_URL: 'http://127.0.0.1:9090',
  NUXT_SESSION_PASSWORD: keys.sessionPassword,
}
const children = []
const run = (name, command, args, options) => {
  const child = spawn(command, args, { stdio: 'inherit', ...options })
  child.on('exit', (code) => {
    console.log(`${name} stopped (${code})`)
    stop(code ?? 0)
  })
  children.push(child)
}
let stopping = false
function stop(code = 0) {
  if (stopping) return
  stopping = true
  for (const child of children) {
    if (process.platform === 'win32') spawnSync('taskkill', ['/F', '/T', '/PID', String(child.pid)], { stdio: 'ignore' })
    else child.kill()
  }
  process.exit(code)
}
process.on('SIGINT', () => stop())
process.on('SIGTERM', () => stop())

run('dummy site', process.execPath, [join(here, 'dummy-site', 'server.mjs')], { env })
run('waf', join(targetDir, 'debug', `waf${exe}`), [join(here, 'waf.yml')], { cwd: state, env })
if (withConsole) run('console', 'npm run dev', [], { cwd: consoleDir, env, shell: true })

console.log(`
  Site behind the WAF   http://localhost:8080        (upstream: http://127.0.0.1:3100)
  Management API        http://127.0.0.1:9090
  Console               http://127.0.0.1:5173
  Access key            ${keys.accessKey}
  Secret key            ${keys.secretKey}
`)
