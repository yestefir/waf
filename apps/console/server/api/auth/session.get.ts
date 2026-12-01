import { consoleSession } from '../../utils/session'
import { sessionCredentials } from '../../utils/waf'

export default defineEventHandler(async (event) => {
  const session = await consoleSession(event)
  return { authenticated: sessionCredentials(session.data) !== null }
})
