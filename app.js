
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
    <h1>SecureAccess 2FA</h1>
    <p>Servidor funcionando correctamente.</p>
    <a href="/register">Crear una cuenta</a>
    <p><a href="/login">Iniciar sesión</a></p>
  `);
});

// Panel privado: requiere ambos factores.
app.get("/dashboard", (req, res) => {
  if (req.session.authState !== "authenticated") {
    return res.status(403).send(
      "Acceso denegado: debes completar ambos factores."
    );
  }

res.send(`
  <h1>Panel principal de SecureAccess</h1>
  <p>Autenticación de dos factores completada.</p>
  <p>Estado de sesión: authenticated</p>

  <form action="/logout" method="POST">
    <button type="submit">Cerrar sesión</button>
  </form>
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
