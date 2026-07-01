/**
 * middleware/rateLimit.js
 * Rate limiting en el BFF como primera línea de defensa.
 * El Auth Service también tiene su propio rate limiting interno.
 */

import rateLimit from 'express-rate-limit'

const buildLimiter = (options) => rateLimit({
  standardHeaders: true,
  legacyHeaders:   false,
  handler: (_req, res) => {
    res.status(429).json({
      error:   'RATE_LIMIT_EXCEEDED',
      message: 'Demasiadas solicitudes. Intenta más tarde.'
    })
  },
  ...options
})

// Para endpoints de login — más estricto
export const loginLimiter = buildLimiter({
  windowMs: 15 * 60 * 1000, // 15 minutos
  max:      10,
  message:  'Demasiados intentos de login.'
})

// Para registro
export const registerLimiter = buildLimiter({
  windowMs: 60 * 60 * 1000, // 1 hora
  max:      5,
  message:  'Demasiados intentos de registro.'
})

// Para refresh — más permisivo
export const refreshLimiter = buildLimiter({
  windowMs: 60 * 1000, // 1 minuto
  max:      30
})

// General para todas las rutas del BFF
export const globalLimiter = buildLimiter({
  windowMs: 60 * 1000,
  max:      100
})
