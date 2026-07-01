/**
 * services/cookieService.js
 * Gestiona las cookies HttpOnly que el BFF setea en el browser.
 *
 * El browser envía estas cookies automáticamente en cada request.
 * JavaScript del frontend NO puede leerlas ni modificarlas (HttpOnly).
 *
 * Cookies que maneja el BFF:
 *  - tc_access   : access token JWT del Auth Service
 *  - refresh_token: refresh token opaco del Auth Service (relay)
 */

import { env } from '../config/env.js'

const BASE_OPTIONS = {
  httpOnly: true,
  secure:   env.COOKIE_SECURE,
  sameSite: env.COOKIE_SAME_SITE,
  path:     '/'
}

/**
 * Setea el access token en una cookie HttpOnly.
 * expiresIn viene en segundos desde el Auth Service.
 */
export function setAccessTokenCookie(res, accessToken, expiresIn = 900) {
  res.cookie(env.ACCESS_TOKEN_COOKIE_NAME, accessToken, {
    ...BASE_OPTIONS,
    maxAge: expiresIn * 1000 // convertir a ms
  })
}

/**
 * Relay de la cookie de refresh que viene del Auth Service.
 * El Auth Service ya setea su propia cookie, pero el BFF necesita
 * capturarla y re-emitirla bajo su propio dominio.
 */
export function setRefreshTokenCookie(res, refreshToken, maxAge) {
  res.cookie(env.REFRESH_COOKIE_NAME, refreshToken, {
    ...BASE_OPTIONS,
    // El path del refresh solo aplica al endpoint de refresh del BFF
    path:   '/api/auth/refresh',
    maxAge: maxAge || env.SESSION_COOKIE_MAX_AGE
  })
}

/**
 * Limpia todas las cookies de autenticación.
 */
export function clearAuthCookies(res) {
  res.clearCookie(env.ACCESS_TOKEN_COOKIE_NAME, { path: '/' })
  res.clearCookie(env.REFRESH_COOKIE_NAME,       { path: '/api/auth/refresh' })
}

/**
 * Extrae el access token de la cookie del request.
 */
export function getAccessTokenFromCookie(req) {
  return req.cookies?.[env.ACCESS_TOKEN_COOKIE_NAME] || null
}

/**
 * Extrae el refresh token de la cookie del request.
 */
export function getRefreshTokenFromCookie(req) {
  return req.cookies?.[env.REFRESH_COOKIE_NAME] || null
}
