
require("dotenv").config();

const express = require("express");
const session = require("express-session");
const path = require("path");

const registerRoutes = require("./routes/register");
const loginRoutes = require("./routes/login");
const setup2faRoutes = require("./routes/setup2fa");
const verify2faRoutes = require("./routes/verify2fa");

const app = express();
const PORT = 3000;

if (!process.env.SESSION_SECRET) {
  throw new Error("Falta SESSION_SECRET en el archivo .env");
}

// Procesamiento de formularios.
app.use(express.urlencoded({ extended: false }));
app.use(express.json());
app.use(express.static(path.join(__dirname, "public")));

// Configuración de sesiones.
app.use(session({
  name: "secureaccess.sid",
  secret: process.env.SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    sameSite: "lax",
    secure: false, // Solo para desarrollo local con HTTP.
    maxAge: 15 * 60 * 1000
  }
}));

app.use(registerRoutes);
app.use(loginRoutes);
app.use(setup2faRoutes);
app.use(verify2faRoutes);

// Página principal.

app.get("/", (req, res) => {
  res.send(`
    <!DOCTYPE html>
    <html lang="es">
    <head>
      <meta charset="UTF-8">
      <meta name="viewport"
            content="width=device-width, initial-scale=1">
      <title>SecureAccess 2FA</title>
      <link rel="stylesheet" href="/styles.css">
    </head>
    <body>
      <main class="container">
        <section class="card">

          <div class="brand">
            <div class="brand-icon">◈</div>
            <h1>SecureAccess 2FA</h1>
            <p>Protección inteligente de identidad</p>
          </div>

          <h2>Bienvenido a SecureAccess</h2>

          <p>
            Protege tu cuenta mediante autenticación
            de dos factores y códigos temporales TOTP.
          </p>

          <div class="status">
            Sistema de autenticación disponible
          </div>

          <a class="btn" href="/login">
            Iniciar sesión
          </a>

          <a class="btn" href="/register">
            Crear una cuenta
          </a>

        </section>

        <p class="footer-text">
          SecureAccess © 2026 | Autenticación segura
        </p>
      </main>
    </body>
    </html>
  `);
});

 // Panel privado: requiere ambos factores.
app.get("/dashboard", (req, res) => {
  if (req.session.authState !== "authenticated") {
    return res.status(403).send(
      "Acceso denegado: debes completar ambos factores."
    );
  }

  res.set("Cache-Control", "no-store");

  res.send(`
    <!DOCTYPE html>
    <html lang="es">
    <head>
      <meta charset="UTF-8">
      <meta name="viewport"
            content="width=device-width, initial-scale=1">
      <title>Panel principal | SecureAccess 2FA</title>
      <link rel="stylesheet" href="/styles.css">
    </head>
    <body>

      <main class="container">
        <section class="card">

          <div class="brand">
            <div class="brand-icon">◈</div>
            <h1>SecureAccess 2FA</h1>
            <p>Panel de seguridad</p>
          </div>

          <div class="status">
            ✓ Autenticación completada correctamente
          </div>

          <h2>Bienvenido al panel principal</h2>

          <p>
            Has iniciado sesión utilizando
            los dos factores de autenticación.
          </p>

          <div class="security-details">
            <p>
              <strong>Primer factor:</strong>
              Contraseña verificada
            </p>

            <p>
              <strong>Segundo factor:</strong>
              Código TOTP validado
            </p>

            <p>
              <strong>Estado de sesión:</strong>
              authenticated
            </p>
          </div>

          <form action="/logout" method="POST">
            <button type="submit">
              Cerrar sesión
            </button>
          </form>

        </section>

        <p class="footer-text">
          SecureAccess © 2026 | Sesión protegida
        </p>
      </main>

    </body>
    </html>
  `);
});

app.post("/logout", (req, res, next) => {
  req.session.destroy((error) => {
    if (error) return next(error);

    res.clearCookie("secureaccess.sid");
    res.redirect("/login");
  });
});

app.listen(PORT, () => {
  console.log(`SecureAccess ejecutándose en http://localhost:${PORT}`);
});
