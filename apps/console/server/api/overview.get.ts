import { consoleSession } from '../utils/session'
import { loadOverview, sessionCredentials } from '../utils/waf'

export default defineEventHandler(async (event) => {
  const session = await consoleSession(event)
  const credentials = sessionCredentials(session.data)
  if (!credentials) throw createError({ statusCode: 401, statusMessage: 'Not authenticated' })
  setResponseHeader(event, 'Cache-Control', 'no-store')
  return loadOverview(credentials)
})
