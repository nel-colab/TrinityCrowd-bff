/**
 * middleware/clientInfo.js
 * Extrae información del cliente para auditoría y rate limiting en el Auth Service.
 * El BFF pasa estos datos como headers internos al Auth Service.
 */

export function getClientInfo(req) {
  return {
    ip:         getClientIp(req),
    userAgent:  req.headers['user-agent']  || '',
    deviceName: req.headers['x-device-name'] || ''
  }
}

function getClientIp(req) {
  // En producción con proxy/load balancer, la IP real viene en X-Forwarded-For
  const forwarded = req.headers['x-forwarded-for']
  if (forwarded) {
    // X-Forwarded-For puede tener múltiples IPs: "client, proxy1, proxy2"
    return forwarded.split(',')[0].trim()
  }
  return req.socket?.remoteAddress || req.ip || ''
}
