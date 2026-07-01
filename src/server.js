/**
 * server.js
 * Punto de entrada del BFF (Backend For Frontend) de TrinityCrowd.
 *
 * Responsabilidades:
 *  - Recibir requests del frontend Vue3
 *  - Gestionar cookies HttpOnly (los tokens NUNCA llegan al browser como JSON)
 *  - Proxy seguro hacia el Auth Service y futuros microservicios
 *  - Primera línea de defensa: rate limiting, CORS, headers de seguridad
 */

import express    from 'express'
import helmet     from 'helmet'
import cors       from 'cors'
import morgan     from 'morgan'
import cookieParser from 'cookie-parser'
import { env }    from './config/env.js'
import authRouter from './routes/auth.js'
import { globalLimiter } from './middleware/rateLimit.js'

const app = express()

// ── Seguridad: headers HTTP ───────────────────────────────────────
app.use(helmet({
  crossOriginResourcePolicy: { policy: 'same-site' },
  contentSecurityPolicy: false // El frontend maneja su propio CSP
}))

// ── CORS: solo el frontend puede llamar al BFF ───────────────────
app.use(cors({
  origin:      env.FRONTEND_URL,
  credentials: true,              // Necesario para que el browser envíe cookies
  methods:     ['GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'],
  allowedHeaders: [
    'Content-Type',
    'Accept',
    'X-Requested-With',
    'X-Device-Name'
  ]
}))

// ── Parsers ───────────────────────────────────────────────────────
app.use(express.json({ limit: '10kb' }))   // Limitar tamaño del body
app.use(cookieParser())

// ── Logging ───────────────────────────────────────────────────────
if (env.isDev) {
  app.use(morgan('dev'))
} else {
  // En producción solo loguear lo necesario (sin datos sensibles)
  app.use(morgan(':method :url :status :response-time ms'))
}

// ── Rate limiting global ──────────────────────────────────────────
app.use(globalLimiter)

// ── Confianza en proxy (para obtener IP real en producción) ───────
app.set('trust proxy', env.isProd ? 1 : false)

// ── Rutas ─────────────────────────────────────────────────────────
app.use('/api/auth', authRouter)

// Health check — para Docker, Kubernetes, load balancers
app.get('/health', (_req, res) => {
  res.status(200).json({ status: 'ok', service: 'trinitycrowd-bff' })
})

// ── 404 ───────────────────────────────────────────────────────────
app.use((_req, res) => {
  res.status(404).json({ error: 'NOT_FOUND', message: 'Ruta no encontrada.' })
})

// ── Error handler global ──────────────────────────────────────────
app.use((err, _req, res, _next) => {
  console.error('[BFF] Error no manejado:', err)
  res.status(500).json({ error: 'INTERNAL_ERROR', message: 'Error interno.' })
})

// ── Arrancar servidor ─────────────────────────────────────────────
app.listen(env.PORT, () => {
  console.log(`
  ┌─────────────────────────────────────────┐
  │   TrinityCrowd BFF                      │
  │   Puerto   : ${env.PORT}                         │
  │   Entorno  : ${env.NODE_ENV}               │
  │   Auth Svc : ${env.AUTH_SERVICE_URL}  │
  │   Frontend : ${env.FRONTEND_URL}       │
  └─────────────────────────────────────────┘
  `)
})

export default app
