import { consoleSession, requireSameOrigin } from '../../utils/session'

export default defineEventHandler(async (event) => {
  requireSameOrigin(event)
  const session = await consoleSession(event)
  await session.clear()
  setResponseHeader(event, 'Cache-Control', 'no-store')
  return { authenticated: false }
})
