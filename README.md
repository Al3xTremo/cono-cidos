# CONOCIDOS

Web estática (`index.html`) + API cifrada sin conocimiento (`api/vault.js`) pensada para desplegar en **Vercel** con **Upstash Redis** (plan gratuito).
Los datos solo existen cifrados; este repositorio **no contiene ningún dato personal en claro**.

## Seguridad

- **Cifrado cero conocimiento en el navegador (`v:3`):** una sola derivación PBKDF2-SHA256 (**1.000.000 de iteraciones**, 512 bits, sal aleatoria de 128 bits) genera dos claves independientes:
  1. Clave AES-256-GCM *no exportable* (`CryptoKey`) que nunca sale del navegador.
  2. Prueba de autenticación (`SHA-256` de la segunda mitad) para demostrar al servidor que conoces la contraseña sin revelarla ni revelar la clave de cifrado.
- **Ni el texto cifrado es público:** `GET /api/vault` solo devuelve la `salt` e iteraciones; el servidor únicamente entrega o guarda el bloque cifrado (`iv` + `ct`) cuando `X-Vault-Auth` coincide (`timingSafeEqual`) y aplica **rate-limiting persistente por IP** (8 intentos / 15 min).
- **Sincronización automática entre dispositivos:** los cambios se cifran en tu dispositivo y se guardan al instante en Redis, con detección de conflictos (`409`) y recarga automática al volver a la pestaña.
- **Cabeceras HTTP de seguridad** en `vercel.json`: CSP estricta con hash SHA-256, `frame-ancestors 'none'`, `HSTS`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`.
- **Lector de Excel (SheetJS 0.20.3) fijado con SRI** y cargado solo al pulsar Importar.
- **Guardas de Git** (`.githooks/pre-commit`): impiden subir Excel/CSV, notas internas o un `vault.json` sin cifrar, y verifican que el hash CSP coincide en `index.html` y `vercel.json`.

## Despliegue en Vercel

1. Importa este repositorio en Vercel (puede ser **privado**).
2. En el proyecto de Vercel ve a **Storage → Create Database → Upstash for Redis** (plan gratuito) y conéctalo al proyecto (inyecta automáticamente `KV_REST_API_URL` / `UPSTASH_REDIS_REST_URL` y su token).
3. Haz **Redeploy** y abre la URL desde cualquier móvil u ordenador.

## Mantenimiento

Tras cualquier cambio en el JavaScript, actualiza el hash CSP en `index.html` y `vercel.json`:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File tools/csp.ps1
```

Activa las guardas tras clonar: `git config core.hooksPath .githooks`
