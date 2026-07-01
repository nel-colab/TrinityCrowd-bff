/**
 * config/httpClient.js
 * Cliente Axios interno que el BFF usa para hablar con el Auth Service.
 * El browser NUNCA ve estas llamadas ni las credenciales que se usan aquí.
 */

import axios from 'axios'
import { env } from './env.js'

export const authClient = axios.create({
  baseURL: env.AUTH_SERVICE_URL,
  timeout: 10000,
  headers: {
    'Content-Type': 'application/json',
    // El tenant por defecto — en el futuro puede venir del subdominio o JWT
    'X-Tenant-Code': 'DEFAULT'
  },
  // El BFF maneja las cookies manualmente, no necesita withCredentials
  withCredentials: false
})

// Log de errores internos (sin exponer detalles al cliente)
authClient.interceptors.response.use(
  (response) => response,
  (error) => {
    const status  = error.response?.status
    const url     = error.config?.url
    const message = error.response?.data?.message || error.message

    console.error(`[AUTH_CLIENT] ${status} ${url} — ${message}`)
    return Promise.reject(error)
  }
)
