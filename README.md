# CONOCIDOS

Web estática (un solo `index.html`) para visualizar un universo privado de personas y conexiones.
Los datos solo existen cifrados; este repositorio **no contiene ningún dato personal en claro**.

## Seguridad

- **Cifrado en el navegador:** AES-256-GCM con clave derivada por PBKDF2-SHA256 (1.000.000 de iteraciones, sal aleatoria de 128 bits). `vault.json` solo contiene `salt`, `iv` y texto cifrado autenticado.
- **La contraseña nunca se guarda ni se envía.** Tras abrir, solo queda en memoria una clave AES *no exportable* (`CryptoKey`).
- **Contraseñas fuertes obligatorias:** mínimo 12 caracteres y nivel «Fuerte» (se recomienda una frase de 4+ palabras).
- **Content-Security-Policy estricta:** solo se ejecuta el script propio (fijado por hash SHA-256); sin conexiones externas salvo fuentes y el lector de Excel.
- **Lector de Excel (SheetJS 0.20.3) fijado con SRI** y cargado solo al importar, nunca en la pantalla de contraseña.
- **Bloqueo automático** tras 10 min de inactividad o 5 min con la pestaña oculta; espera creciente tras intentos fallidos; no se puede incrustar en iframes.
- **Guardas de Git** (`.githooks/pre-commit`): impiden subir Excel/CSV, notas internas o un `vault.json` sin cifrar.

## Mantenimiento

Tras cualquier cambio en el JavaScript, actualiza el hash CSP:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File tools/csp.ps1
```

Activa las guardas tras clonar: `git config core.hooksPath .githooks`
