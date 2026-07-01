/**
 * config/env.js
 * Carga y valida todas las variables de entorno al arrancar.
 * Si falta alguna crítica, el proceso termina con error claro.
 */

import 'dotenv/config'

const required = (key) => {
  const value = process.env[key]
  if (!value || value.trim() === '') {
    console.error(`[ENV] Variable de entorno requerida no encontrada: ${key}`)
    process.exit(1)
  }
  return value.trim()
}

const optional = (key, defaultValue = '') =>
  (process.env[key] || defaultValue).trim()

export const env = {
  NODE_ENV:    optional('NODE_ENV', 'development'),
  PORT:        parseInt(optional('PORT', '3000'), 10),
  isDev:       optional('NODE_ENV', 'development') === 'development',
  isProd:      optional('NODE_ENV', 'development') === 'production',

  // Frontend
  FRONTEND_URL: optional('FRONTEND_URL', 'http://localhost:5173'),

  // Auth Service
  AUTH_SERVICE_URL: optional('AUTH_SERVICE_URL', 'http://localhost:4100/api/v1'),

  // Google OAuth
  GOOGLE_CLIENT_ID:       required('GOOGLE_CLIENT_ID'),
  GOOGLE_CLIENT_SECRET:   required('GOOGLE_CLIENT_SECRET'),
  GOOGLE_REDIRECT_URI:    optional('GOOGLE_REDIRECT_URI', 'http://localhost:3000/api/auth/google/callback'),
  GOOGLE_SUCCESS_REDIRECT: optional('GOOGLE_SUCCESS_REDIRECT', 'http://localhost:5173/'),
  GOOGLE_ERROR_REDIRECT:   optional('GOOGLE_ERROR_REDIRECT', 'http://localhost:5173/login?error=google_auth_failed'),

  // Sesión / Cookies
  SESSION_SECRET:           required('SESSION_SECRET'),
  SESSION_COOKIE_NAME:      optional('SESSION_COOKIE_NAME', 'tc_session'),
  SESSION_COOKIE_MAX_AGE:   parseInt(optional('SESSION_COOKIE_MAX_AGE', '2592000000'), 10),
  ACCESS_TOKEN_COOKIE_NAME: optional('ACCESS_TOKEN_COOKIE_NAME', 'tc_access'),
  REFRESH_COOKIE_NAME:      optional('REFRESH_COOKIE_NAME', 'refresh_token'),

  // Seguridad
  COOKIE_SECURE:    optional('COOKIE_SECURE', 'false') === 'true',
  COOKIE_SAME_SITE: optional('COOKIE_SAME_SITE', 'Lax'),
}
