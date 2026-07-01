/**
 * middleware/requireAuth.js
 * Verifica que el request tiene un access token válido en la cookie HttpOnly.
 * Se usa en todas las rutas protegidas del BFF.
 *
 * Si el token expiró, intenta renovarlo automáticamente con el refresh token.
 */

import * as authService from '../services/authService.js'
import {
  getAccessTokenFromCookie,
  getRefreshTokenFromCookie,
  setAccessTokenCookie,
  setRefreshTokenCookie,
  clearAuthCookies
} from '../services/cookieService.js'
import { getClientInfo } from './clientInfo.js'

export async function requireAuth(req, res, next) {
  const accessToken = getAccessTokenFromCookie(req)

  if (!accessToken) {
    return res.status(401).json({ error: 'NO_SESSION', message: 'Sesión requerida.' })
  }

  try {
    // Valida el token con el Auth Service
    const userData = await authService.me({ accessToken })
    req.user        = userData
    req.accessToken = accessToken
    return next()
  } catch (error) {
    const status = error.response?.status

    // Token expirado (401) — intentar refresh automático
    if (status === 401) {
      return await attemptRefresh(req, res, next)
    }

    // Token revocado u otro error
    clearAuthCookies(res)
    return res.status(401).json({ error: 'SESSION_INVALID', message: 'Sesión inválida.' })
  }
}

async function attemptRefresh(req, res, next) {
  const refreshToken = getRefreshTokenFromCookie(req)

  if (!refreshToken) {
    clearAuthCookies(res)
    return res.status(401).json({ error: 'SESSION_EXPIRED', message: 'Sesión expirada.' })
  }

  try {
    const clientInfo = getClientInfo(req)
    const result     = await authService.refresh({ refreshToken, ...clientInfo })

    // Nuevas cookies con los tokens rotados
    setAccessTokenCookie(res, result.accessToken, result.expiresIn)
    if (result.refreshToken) {
      setRefreshTokenCookie(res, result.refreshToken)
    }

    // Continuar con el request usando el nuevo access token
    const userData = await authService.me({ accessToken: result.accessToken })
    req.user        = userData
    req.accessToken = result.accessToken
    return next()
  } catch {
    clearAuthCookies(res)
    return res.status(401).json({ error: 'SESSION_EXPIRED', message: 'Sesión expirada. Inicia sesión nuevamente.' })
  }
}
