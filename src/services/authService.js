/**
 * services/authService.js
 * CAMBIO: agregado verifyMfaChallenge()
 */

import { authClient } from '../config/httpClient.js'

export async function login({ email, password, ip, userAgent, deviceName }) {
  const response = await authClient.post('/auth/login', { email, password }, {
    headers: buildClientHeaders({ ip, userAgent, deviceName })
  })
  return extractAuthData(response)
}

export async function federatedLogin({ idToken, ip, userAgent, deviceName }) {
  const response = await authClient.post('/auth/federated/login', {
    provider: 'GOOGLE',
    idToken
  }, {
    headers: buildClientHeaders({ ip, userAgent, deviceName })
  })
  return extractAuthData(response)
}

export async function register({ firstName, lastName, displayName, email, password, ip, userAgent, deviceName }) {
  await authClient.post('/auth/register', {
    firstName, lastName, displayName, email, password
  }, {
    headers: buildClientHeaders({ ip, userAgent, deviceName })
  })
  return { pendingVerification: true }
}

export async function refresh({ refreshToken, ip, userAgent, deviceName }) {
  const response = await authClient.post('/auth/refresh', null, {
    headers: {
      ...buildClientHeaders({ ip, userAgent, deviceName }),
      'Cookie': `refresh_token=${refreshToken}`
    }
  })
  return extractAuthData(response)
}

export async function logout({ accessToken, refreshToken, ip, userAgent, deviceName }) {
  await authClient.post('/auth/logout', null, {
    headers: {
      ...buildClientHeaders({ ip, userAgent, deviceName }),
      ...(accessToken  ? { 'Authorization': `Bearer ${accessToken}` }  : {}),
      ...(refreshToken ? { 'Cookie': `refresh_token=${refreshToken}` } : {})
    }
  })
}

export async function me({ accessToken }) {
  const response = await authClient.get('/auth/me', {
    headers: { 'Authorization': `Bearer ${accessToken}` }
  })
  return response.data
}

export async function verifyEmail({ token, ip, userAgent, deviceName }) {
  await authClient.post('/auth/email-verification/verify', { token }, {
    headers: buildClientHeaders({ ip, userAgent, deviceName })
  })
}

export async function resendEmailVerification({ email, ip, userAgent, deviceName }) {
  await authClient.post('/auth/email-verification/resend', { email }, {
    headers: buildClientHeaders({ ip, userAgent, deviceName })
  })
}

/**
 * Verifica el challenge MFA con el código TOTP del usuario.
 * El Auth Service valida el código y emite tokens si es correcto.
 *
 * POST /auth/mfa/challenges/verify
 * Body: { challengeId, code }
 */
export async function verifyMfaChallenge({ challengeId, code, ip, userAgent, deviceName }) {
  const response = await authClient.post('/auth/mfa/challenges/verify', {
    challengeId,
    code
  }, {
    headers: buildClientHeaders({ ip, userAgent, deviceName })
  })
  return extractAuthData(response)
}

// ── Helpers ───────────────────────────────────────────────────────

function buildClientHeaders({ ip, userAgent, deviceName }) {
  return {
    ...(ip         ? { 'X-Forwarded-For':  ip }         : {}),
    ...(userAgent  ? { 'User-Agent':        userAgent }  : {}),
    ...(deviceName ? { 'X-Device-Name':     deviceName } : {})
  }
}

function extractAuthData(response) {
  const data           = response.data
  const setCookieHeader = response.headers['set-cookie'] || []
  const refreshToken   = extractRefreshTokenFromSetCookie(setCookieHeader)

  return {
    authenticated:   data.authenticated   ?? (!!data.accessToken),
    status:          data.status,
    accessToken:     data.accessToken     || null,
    tokenType:       data.tokenType       || 'Bearer',
    expiresIn:       data.expiresIn       || 900,
    scope:           data.scope           || '',
    sessionId:       data.sessionId       || null,
    userId:          data.userId          || null,
    mfaRequired:     data.mfaRequired     || false,
    mfaChallengeId:  data.mfaChallengeId  || null,
    availableFactors: data.availableFactors || [],
    refreshToken
  }
}

function extractRefreshTokenFromSetCookie(setCookieArray) {
  for (const cookie of setCookieArray) {
    const match = cookie.match(/^refresh_token=([^;]+)/)
    if (match) return match[1]
  }
  return null
}
