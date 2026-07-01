/**
 * services/googleOAuthService.js
 * Maneja el flujo OAuth 2.0 con Google en el servidor.
 *
 * FLUJO COMPLETO (Authorization Code Flow — el más seguro):
 * 1. BFF genera URL de Google con state anti-CSRF
 * 2. Browser redirige a Google
 * 3. Google redirige al BFF con ?code=...&state=...
 * 4. BFF valida state, intercambia code por tokens con Google
 * 5. BFF extrae el idToken y lo manda al Auth Service
 * 6. BFF recibe JWT propio y lo setea en cookie HttpOnly
 *
 * El CLIENT_SECRET de Google NUNCA sale del servidor.
 */

import axios from 'axios'
import { env } from '../config/env.js'

const GOOGLE_AUTH_URL  = 'https://accounts.google.com/o/oauth2/v2/auth'
const GOOGLE_TOKEN_URL = 'https://oauth2.googleapis.com/token'

/**
 * Genera la URL de autorización de Google.
 * El `state` es un valor aleatorio que se guarda en sesión para prevenir CSRF.
 */
export function buildGoogleAuthUrl(state) {
  const params = new URLSearchParams({
    client_id:     env.GOOGLE_CLIENT_ID,
    redirect_uri:  env.GOOGLE_REDIRECT_URI,
    response_type: 'code',
    scope:         'openid email profile',
    access_type:   'offline',
    state,
    prompt:        'select_account'
  })

  return `${GOOGLE_AUTH_URL}?${params.toString()}`
}

/**
 * Intercambia el authorization code por tokens de Google.
 * Devuelve el id_token OIDC que necesita el Auth Service.
 */
export async function exchangeCodeForIdToken(code) {
  const response = await axios.post(GOOGLE_TOKEN_URL, new URLSearchParams({
    code,
    client_id:     env.GOOGLE_CLIENT_ID,
    client_secret: env.GOOGLE_CLIENT_SECRET,
    redirect_uri:  env.GOOGLE_REDIRECT_URI,
    grant_type:    'authorization_code'
  }), {
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' }
  })

  const { id_token } = response.data

  if (!id_token) {
    throw new Error('Google no devolvió id_token')
  }

  return id_token
}

/**
 * Genera un state aleatorio para el flujo OAuth (anti-CSRF).
 */
export function generateOAuthState() {
  return crypto.randomUUID()
}

/**
 * Valida que el state del callback coincide con el guardado en sesión.
 */
export function validateOAuthState(sessionState, callbackState) {
  if (!sessionState || !callbackState) return false
  return sessionState === callbackState
}
