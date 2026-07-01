# TrinityCrowd BFF

Backend For Frontend de TrinityCrowd. Proxy seguro entre el frontend Vue3 y los microservicios internos.

## Por qué existe el BFF

En una plataforma con pagos, los tokens JWT **nunca deben vivir en el browser** (localStorage o variables JS). Un XSS los robaría instantáneamente. El BFF resuelve esto:

- El browser solo maneja **cookies HttpOnly** (inaccesibles desde JavaScript)
- El JWT vive en el servidor, no en el cliente
- El `GOOGLE_CLIENT_SECRET` nunca sale del servidor
- Primera línea de defensa: rate limiting, CORS, validación

## Arquitectura

```
Browser (Vue3 :5173)
    │  cookies HttpOnly (tc_access, refresh_token)
    ▼
BFF (Node/Express :3000)           ← este proyecto
    │  JWT Bearer + headers internos
    ▼
Auth Service (Spring Boot :4100)
    │
    ▼
PostgreSQL + Redis
```

## Requisitos

- Node.js >= 20
- Auth Service corriendo en :4100
- Credenciales de Google OAuth configuradas

## Configuración

```bash
cp .env.example .env
# Editar .env con tus valores reales
```

Variables críticas:
| Variable | Descripción |
|---|---|
| `GOOGLE_CLIENT_ID` | Client ID de Google Cloud Console |
| `GOOGLE_CLIENT_SECRET` | Client Secret (NUNCA exponer al frontend) |
| `GOOGLE_REDIRECT_URI` | Debe estar registrada en Google Cloud Console |
| `SESSION_SECRET` | Mínimo 32 chars aleatorios en producción |
| `AUTH_SERVICE_URL` | URL del Auth Service Spring Boot |
| `FRONTEND_URL` | URL del frontend Vue3 (para CORS) |

## Instalación y ejecución

```bash
npm install

# Desarrollo (con hot-reload)
npm run dev

# Producción
npm start
```

## Endpoints que expone al frontend

| Método | Ruta | Descripción |
|---|---|---|
| `GET` | `/api/auth/google/init` | Inicia flujo OAuth con Google |
| `GET` | `/api/auth/google/callback` | Callback de Google (no llamar directamente) |
| `POST` | `/api/auth/login` | Login con email/password |
| `POST` | `/api/auth/register` | Registro de nueva cuenta |
| `POST` | `/api/auth/refresh` | Rota el refresh token |
| `POST` | `/api/auth/logout` | Cierra sesión |
| `GET` | `/api/auth/me` | Datos del usuario autenticado |
| `POST` | `/api/auth/email-verification/verify` | Verifica email |
| `POST` | `/api/auth/email-verification/resend` | Reenvía verificación |
| `GET` | `/health` | Health check |

## Configuración de Google Cloud Console

1. Ir a https://console.cloud.google.com/apis/credentials
2. Crear credencial OAuth 2.0 → Aplicación web
3. Agregar en "Orígenes JavaScript autorizados":
   - `http://localhost:5173` (desarrollo)
   - `https://tudominio.com` (producción)
4. Agregar en "URIs de redireccionamiento autorizados":
   - `http://localhost:3000/api/auth/google/callback` (desarrollo)
   - `https://api.tudominio.com/api/auth/google/callback` (producción)
5. Copiar `Client ID` y `Client Secret` al `.env`
6. En el Auth Service: `APP_SECURITY_GOOGLE_ENABLED=true` y `APP_SECURITY_GOOGLE_AUDIENCES=tu-client-id`

## Variables de entorno del Auth Service que debes configurar

```bash
# En tu .env del Auth Service (Spring Boot)
APP_SECURITY_CORS_ENABLED=false        # El BFF es el único cliente, no necesita CORS
APP_SECURITY_GOOGLE_ENABLED=true
APP_SECURITY_GOOGLE_AUDIENCES=tu-google-client-id.apps.googleusercontent.com
APP_SECURITY_EMAIL_VERIFICATION_REQUIRED=true
```

## Migración al API Gateway (futuro)

Cuando tengas el API Gateway, solo cambia `AUTH_SERVICE_URL` en el `.env` del BFF para que apunte al gateway en vez de directo al Auth Service. No se necesita cambiar código.

```bash
# Antes (desarrollo)
AUTH_SERVICE_URL=http://localhost:4100/api/v1

# Después (con API Gateway)
AUTH_SERVICE_URL=http://localhost:8080/api/v1
```
