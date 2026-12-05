
# SecureAccess 2FA

Proyecto integrador de Ingeniería de Software dedicado al desarrollo de un sistema web de autenticación de dos factores (2FA).

## Descripción

SecureAccess 2FA es una aplicación web que permite registrar usuarios e iniciar sesión mediante dos mecanismos de autenticación:

1. Contraseña personal, protegida con Argon2id.
2. Código temporal de seis dígitos (TOTP), generado por Google Authenticator u otra aplicación compatible.

El sistema administra los estados de sesión para impedir el acceso al panel privado mientras no se completen ambos factores.

## Tecnologías utilizadas

- Node.js: entorno de ejecución.
- Express: servidor y rutas web.
- SQLite y better-sqlite3: almacenamiento de usuarios.
- Argon2id: protección de contraseñas.
- express-session: gestión de sesiones.
- otplib: generación y validación TOTP.
- qrcode: generación de códigos QR.
- AES-256-GCM: cifrado de secretos TOTP.
- HTML: interfaces web.
- Git y GitHub: control de versiones.

## Estructura del proyecto

```text
SecureAccess-2FA/
├── auth/
│   ├── crypto.js
│   ├── login.js
│   ├── register.js
│   ├── setup2fa.js
│   └── totp.js
├── database/
│   └── db.js
├── routes/
│   ├── login.js
│   ├── register.js
│   ├── setup2fa.js
│   └── verify2fa.js
├── views/
│   ├── login.html
│   └── register.html
├── public/
├── app.js
├── package.json
├── package-lock.json
├── .gitignore
└── .env.example
```

## Requisitos

- Node.js compatible con las dependencias del proyecto.
- npm.
- Navegador web.
- Aplicación autenticadora compatible con TOTP.
- Git, para clonar el repositorio.

## Instalación

1. Clonar el repositorio:

```bash
git clone https://github.com/NotGoth74/SecureAccess-2FA.git
```

2. Entrar en el directorio:

```bash
cd SecureAccess-2FA
```

3. Instalar dependencias:

```bash
npm install
```

En PowerShell, si la ejecución de npm está bloqueada, se puede utilizar `npm.cmd install`.

4. Crear un archivo `.env` en la raíz, utilizando `.env.example` como referencia.

5. Generar dos claves aleatorias diferentes:

```bash
node -e "console.log(require('node:crypto').randomBytes(32).toString('hex'))"
```

Ejecutar dos veces y colocar los resultados en `SESSION_SECRET` y `TOTP_ENCRYPTION_KEY`.

6. Iniciar la aplicación:

```bash
node app.js
```

7. Abrir en el navegador:

http://localhost:3000

La base de datos SQLite se prepara automáticamente al iniciar los módulos que la utilizan.

## Funcionamiento del sistema

### Registro

El usuario introduce un correo electrónico y una contraseña de al menos 12 caracteres. El servidor valida los datos y almacena un hash Argon2id en SQLite.

### Primer factor

El sistema comprueba las credenciales. Si son correctas, crea una sesión con estado `pending_2fa`.

### Configuración del segundo factor

El sistema genera un secreto TOTP individual, lo almacena cifrado y presenta un código QR. El usuario lo escanea con su aplicación autenticadora y confirma la vinculación mediante un código temporal.

### Verificación TOTP

Durante el inicio de sesión, el usuario introduce un código de seis dígitos. El servidor comprueba su validez y registra el intervalo del último código aceptado para impedir reutilizaciones.

Si la verificación es correcta, la sesión cambia a `authenticated`.

### Panel privado

La ruta `/dashboard` solamente permite el acceso cuando la sesión tiene estado `authenticated`.

### Cierre de sesión

El usuario puede cerrar sesión. El servidor invalida su sesión y bloquea cualquier nuevo acceso al panel hasta que vuelva a autenticarse.

## Pruebas realizadas

| ID | Escenario | Resultado |
|----|-----------|-----------|
| P01 | Contraseña correcta | Superada |
| P02 | Contraseña incorrecta | Superada |
| P03 | Código TOTP válido | Superada |
| P04 | Código TOTP incorrecto | Superada |
| P05 | Código TOTP expirado | Superada |
| P06 | Reutilización de código | Superada |
| P07 | Acceso al panel sin sesión | Superada |
| P08 | Acceso al panel con 2FA pendiente | Superada |
| P09 | Límite de intentos TOTP por sesión | Superada |
| P10 | Cierre e invalidación de sesión | Superada |

Las pruebas corresponden al prototipo local y no sustituyen una auditoría de seguridad completa.

## Consideraciones de seguridad

- Las contraseñas no se almacenan en texto plano.
- Los secretos TOTP se protegen con AES-256-GCM.
- La información sensible se configura mediante variables de entorno.
- Los archivos `.env` y las bases de datos locales están excluidos de Git.
- Las rutas privadas verifican el estado de autenticación en el servidor.
- Se impide reutilizar intervalos TOTP ya aceptados.
- Existe una limitación básica de intentos incorrectos por sesión.

Este proyecto es un prototipo académico ejecutado en un entorno local. Antes de desplegarlo públicamente sería necesario implementar HTTPS, almacenamiento persistente de sesiones, protección CSRF completa y controles de intentos persistentes por cuenta y dirección IP.

## Conclusión

El proyecto permitió aplicar las fases de análisis, diseño, construcción y pruebas de Ingeniería de Software mediante un sistema de autenticación de dos factores.

La implementación demuestra que verificar una contraseña no debe conceder automáticamente acceso a los recursos privados. La administración de estados de sesión y la validación del segundo factor son fundamentales para controlar adecuadamente el acceso.

## Repositorio

Desarrollado como proyecto integrador universitario.

GitHub: https://github.com/NotGoth74/SecureAccess-2FA
