/**
 * routes/auth.js
 * CAMBIO: agregado POST /api/auth/mfa/verify
 */

import { Router } from 'express'
import * as authService from '../services/authService.js'
import * as googleOAuth from '../services/googleOAuthService.js'
import {
  setAccessTokenCookie,
  setRefreshTokenCookie,
  clearAuthCookies,
  getAccessTokenFromCookie,
  getRefreshTokenFromCookie
} from '../services/cookieService.js'
import { getClientInfo }   from '../middleware/clientInfo.js'
import { requireAuth }     from '../middleware/requireAuth.js'
import { loginLimiter, registerLimiter, refreshLimiter } from '../middleware/rateLimit.js'
import { env } from '../config/env.js'

const router = Router()

// ── Google OAuth ───────────────────────────────────────────────────

router.get('/google/init', (req, res) => {
  const state = googleOAuth.generateOAuthState()
  res.cookie('oauth_state', state, {
    httpOnly: true,
    secure:   env.COOKIE_SECURE,
    sameSite: 'Lax',
    maxAge:   10 * 60 * 1000,
    path:     '/api/auth/google'
  })
  const googleUrl = googleOAuth.buildGoogleAuthUrl(state)
  res.redirect(googleUrl)
})

router.get('/google/callback', async (req, res) => {
  const { code, state, error } = req.query

  if (error) {
    console.warn(`[AUTH] Google OAuth error: ${error}`)
    return res.redirect(env.GOOGLE_ERROR_REDIRECT)
  }

  const savedState = req.cookies?.oauth_state
  if (!googleOAuth.validateOAuthState(savedState, state)) {
    console.warn('[AUTH] OAuth state inválido — posible CSRF')
    return res.redirect(`${env.GOOGLE_ERROR_REDIRECT}&reason=invalid_state`)
  }

  res.clearCookie('oauth_state', { path: '/api/auth/google' })

  if (!code) {
    return res.redirect(`${env.GOOGLE_ERROR_REDIRECT}&reason=no_code`)
  }

  try {
    const clientInfo    = getClientInfo(req)
    const idToken       = await googleOAuth.exchangeCodeForIdToken(code)
    const googleProfile = extractGoogleProfile(idToken)
    const result        = await authService.federatedLogin({ idToken, ...clientInfo })

    if (!result.authenticated) {
      // MFA requerido — redirigir al frontend con el challengeId
      if (result.mfaRequired) {
        const params = new URLSearchParams({
          mfa:         'required',
          challengeId: result.mfaChallengeId,
          // Pasar perfil para guardarlo en caché después de resolver MFA
          name:   googleProfile.name  || '',
          email:  googleProfile.email || ''
        })
        return res.redirect(`${env.FRONTEND_URL}/mfa?${params.toString()}`)
      }
      const reason = result.status?.toLowerCase() || 'pending'
      return res.redirect(`${env.GOOGLE_ERROR_REDIRECT}&reason=${reason}`)
    }

    setAccessTokenCookie(res, result.accessToken, result.expiresIn)
    if (result.refreshToken) setRefreshTokenCookie(res, result.refreshToken)

    const profileParams = buildProfileParams(googleProfile)
    return res.redirect(`${env.GOOGLE_SUCCESS_REDIRECT}?oauth=success&${profileParams}`)

  } catch (err) {
    console.error('[AUTH] Error en Google callback:', err.message)
    return res.redirect(`${env.GOOGLE_ERROR_REDIRECT}&reason=server_error`)
  }
})

// ── Login email/password ───────────────────────────────────────────

router.post('/login', loginLimiter, async (req, res) => {
  const { email, password } = req.body

  if (!email || !password) {
    return res.status(400).json({ error: 'VALIDATION_ERROR', message: 'Email y contraseña son requeridos.' })
  }

  try {
    const clientInfo = getClientInfo(req)
    const result     = await authService.login({ email, password, ...clientInfo })

    if (!result.authenticated) {
      // MFA requerido — devolver challengeId al frontend
      if (result.mfaRequired) {
        return res.status(200).json({
          authenticated:  false,
          status:         'MFA_REQUIRED',
          mfaRequired:    true,
          mfaChallengeId: result.mfaChallengeId,
          availableFactors: result.availableFactors || ['TOTP']
        })
      }
      return res.status(202).json({
        authenticated: false,
        status:        result.status
      })
    }

    setAccessTokenCookie(res, result.accessToken, result.expiresIn)
    if (result.refreshToken) setRefreshTokenCookie(res, result.refreshToken)

    return res.status(200).json({
      authenticated: true,
      status:        'AUTHENTICATED',
      sessionId:     result.sessionId,
      userId:        result.userId
    })

  } catch (err) {
    return handleAuthError(err, res)
  }
})

// ── Registro ───────────────────────────────────────────────────────

router.post('/register', registerLimiter, async (req, res) => {
  const { name, email, password, firstName, lastName } = req.body

  if (!email || !password) {
    return res.status(400).json({ error: 'VALIDATION_ERROR', message: 'Email y contraseña son requeridos.' })
  }

  try {
    const clientInfo  = getClientInfo(req)
    const parts       = (name || '').trim().split(' ')
    const first       = firstName || parts[0] || ''
    const last        = lastName  || parts.slice(1).join(' ') || ''
    const displayName = name?.trim() || `${first} ${last}`.trim()

    await authService.register({ firstName: first, lastName: last, displayName, email, password, ...clientInfo })

    return res.status(202).json({
      pendingVerification: true,
      message: 'Revisa tu email para verificar tu cuenta.'
    })
  } catch (err) {
    return handleAuthError(err, res)
  }
})

// ── MFA verify ────────────────────────────────────────────────────

/**
 * POST /api/auth/mfa/verify
 * Body: { challengeId, code }
 * Resuelve el challenge MFA y setea las cookies si el código es válido.
 */
router.post('/mfa/verify', async (req, res) => {
  const { challengeId, code } = req.body

  if (!challengeId || !code) {
    return res.status(400).json({ error: 'VALIDATION_ERROR', message: 'challengeId y code son requeridos.' })
  }

  try {
    const clientInfo = getClientInfo(req)
    const result     = await authService.verifyMfaChallenge({ challengeId, code, ...clientInfo })

    if (!result.authenticated) {
      return res.status(401).json({ error: 'MFA_INVALID', message: 'Código incorrecto o expirado.' })
    }

    setAccessTokenCookie(res, result.accessToken, result.expiresIn)
    if (result.refreshToken) setRefreshTokenCookie(res, result.refreshToken)

    return res.status(200).json({
      authenticated: true,
      status:        'AUTHENTICATED',
      sessionId:     result.sessionId
    })

  } catch (err) {
    return handleAuthError(err, res)
  }
})

// ── Refresh ────────────────────────────────────────────────────────

router.post('/refresh', refreshLimiter, async (req, res) => {
  const refreshToken = getRefreshTokenFromCookie(req)

  if (!refreshToken) {
    return res.status(401).json({ error: 'NO_REFRESH_TOKEN', message: 'No hay sesión activa.' })
  }

  try {
    const clientInfo = getClientInfo(req)
    const result     = await authService.refresh({ refreshToken, ...clientInfo })

    setAccessTokenCookie(res, result.accessToken, result.expiresIn)
    if (result.refreshToken) setRefreshTokenCookie(res, result.refreshToken)

    return res.status(200).json({ refreshed: true })
  } catch {
    clearAuthCookies(res)
    return res.status(401).json({ error: 'REFRESH_FAILED', message: 'Sesión expirada.' })
  }
})

// ── Logout ────────────────────────────────────────────────────────

router.post('/logout', async (req, res) => {
  const accessToken  = getAccessTokenFromCookie(req)
  const refreshToken = getRefreshTokenFromCookie(req)

  try {
    const clientInfo = getClientInfo(req)
    await authService.logout({ accessToken, refreshToken, ...clientInfo })
  } catch (err) {
    console.warn('[AUTH] Error al hacer logout en Auth Service:', err.message)
  } finally {
    clearAuthCookies(res)
  }

  return res.status(204).send()
})

// ── Me ────────────────────────────────────────────────────────────

router.get('/me', requireAuth, (req, res) => {
  return res.status(200).json({
    user: {
      sub:           req.user.sub,
      tenantId:      req.user.tenantId,
      sessionId:     req.user.sessionId,
      emailVerified: req.user.emailVerified || false,
      roles:         req.user.roles         || [],
      permissions:   req.user.permissions   || [],
      scope:         req.user.scope
    }
  })
})

// ── Verificación de email ─────────────────────────────────────────

router.post('/email-verification/verify', async (req, res) => {
  const { token } = req.body
  if (!token) {
    return res.status(400).json({ error: 'VALIDATION_ERROR', message: 'Token requerido.' })
  }
  try {
    const clientInfo = getClientInfo(req)
    await authService.verifyEmail({ token, ...clientInfo })
    return res.status(204).send()
  } catch (err) {
    return handleAuthError(err, res)
  }
})

router.post('/email-verification/resend', async (req, res) => {
  const { email } = req.body
  if (!email) {
    return res.status(400).json({ error: 'VALIDATION_ERROR', message: 'Email requerido.' })
  }
  try {
    const clientInfo = getClientInfo(req)
    await authService.resendEmailVerification({ email, ...clientInfo })
    return res.status(202).json({ message: 'Si el email existe, recibirás un nuevo enlace.' })
  } catch (err) {
    return handleAuthError(err, res)
  }
})

// ── Helpers ───────────────────────────────────────────────────────

function extractGoogleProfile(idToken) {
  try {
    const payload = JSON.parse(
      Buffer.from(idToken.split('.')[1], 'base64url').toString('utf8')
    )
    return {
      name:   payload.name    || null,
      email:  payload.email   || null,
      avatar: payload.picture || null
    }
  } catch {
    return { name: null, email: null, avatar: null }
  }
}

function buildProfileParams(profile) {
  const params = new URLSearchParams()
  if (profile.name)   params.set('name',   profile.name)
  if (profile.email)  params.set('email',  profile.email)
  if (profile.avatar) params.set('avatar', profile.avatar)
  return params.toString()
}

function handleAuthError(err, res) {
  const status = err.response?.status
  const data   = err.response?.data

  if (status === 400) return res.status(400).json({ error: 'VALIDATION_ERROR',   message: data?.message || 'Datos inválidos.' })
  if (status === 401) return res.status(401).json({ error: 'UNAUTHORIZED',        message: 'Credenciales incorrectas o cuenta no habilitada.' })
  if (status === 429) return res.status(429).json({ error: 'RATE_LIMIT_EXCEEDED', message: 'Demasiados intentos. Espera unos minutos.' })

  console.error('[AUTH] Error interno:', err.message)
  return res.status(500).json({ error: 'INTERNAL_ERROR', message: 'Error interno. Intenta más tarde.' })
}

export default router
