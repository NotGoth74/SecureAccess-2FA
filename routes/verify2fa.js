
const express = require("express");
const crypto = require("node:crypto");
const { verify } = require("otplib");

const db = require("../database/db");
const { descifrarSecreto } = require("../auth/crypto");

const router = express.Router();

function comprobarPendiente(req, res, next) {
  if (
    req.session.authState !== "pending_2fa" ||
    !req.session.userId
  ) {
    return res.redirect("/login");
  }

  res.set("Cache-Control", "no-store");
  next();
}

// Mostrar formulario del segundo factor.
router.get("/verify-2fa", comprobarPendiente, (req, res) => {
  const usuario = db.prepare(`
    SELECT totp_secret FROM users WHERE id = ?
  `).get(req.session.userId);

  if (!usuario) {
    return res.status(404).send("Usuario no encontrado.");
  }

  // Si todavía no se ha configurado 2FA.
  if (!usuario.totp_secret) {
    return res.redirect("/setup-2fa");
  }

  req.session.verifyCsrf ??= crypto.randomBytes(32).toString("hex");

  res.send(`
    <!DOCTYPE html>
    <html lang="es">
    <head>
      <meta charset="UTF-8">
      <meta name="viewport"
            content="width=device-width, initial-scale=1">
      <title>Verificación 2FA | SecureAccess</title>
      <link rel="stylesheet" href="/styles.css">
    </head>
    <body>
      <main class="container">
        <section class="card">

          <div class="brand">
            <div class="brand-icon">◇</div>
            <h1>SecureAccess 2FA</h1>
            <p>Verificación de identidad</p>
          </div>

          <h2>Segundo factor de autenticación</h2>

          <p>
            Abre Google Authenticator e introduce
            el código temporal de seis dígitos.
          </p>

          <div class="status">
            Primer factor verificado correctamente
          </div>

          <form action="/verify-2fa" method="POST">
            <input
              type="hidden"
              name="_csrf"
              value="${req.session.verifyCsrf}"
            >

            <label for="codigo">
              Código de verificación
            </label>

            <input
              id="codigo"
              type="text"
              name="codigo"
              placeholder="000000"
              inputmode="numeric"
              autocomplete="one-time-code"
              pattern="[0-9]{6}"
              maxlength="6"
              required
            >

            <button type="submit">
              Verificar y acceder
            </button>
          </form>

          <p class="footer-text">
            Los códigos cambian cada 30 segundos.
          </p>

        </section>

        <p class="footer-text">
          SecureAccess © 2026 | Acceso protegido
        </p>
      </main>
    </body>
    </html>
  `);
}); // Aquí estaba el cierre que faltaba.

// Validar el código e iniciar sesión completamente.
router.post("/verify-2fa", comprobarPendiente, async (req, res, next) => {
  try {
    if (
      !req.session.verifyCsrf ||
      req.body._csrf !== req.session.verifyCsrf
    ) {
      return res.status(403).send("Solicitud no válida.");
    }

    const codigo = String(req.body.codigo || "");

    // Control básico de intentos por sesión.
    req.session.intentos2FA ??= 0;

    if (req.session.intentos2FA >= 5) {
      return req.session.destroy(() => {
        res.status(429).send(
          "Demasiados intentos. Inicia sesión nuevamente."
        );
      });
    }

    if (!/^\d{6}$/.test(codigo)) {
      req.session.intentos2FA++;
      return res.status(400).send("Código no válido.");
    }

    const usuario = db.prepare(`
      SELECT id, totp_secret, last_totp_step
      FROM users WHERE id = ?
    `).get(req.session.userId);

    if (!usuario || !usuario.totp_secret) {
      return res.status(403).send("2FA no configurado.");
    }

    const secreto = descifrarSecreto(usuario.totp_secret);

    const opciones = {
      secret: secreto,
      token: codigo
    };

    if (usuario.last_totp_step !== null) {
      opciones.afterTimeStep = usuario.last_totp_step;
    }

    const resultado = await verify(opciones);

    if (!resultado.valid) {
      req.session.intentos2FA++;

      return res.status(401).send(
        "Código incorrecto, expirado o utilizado anteriormente."
      );
    }

    // Actualización atómica para impedir reutilización.
    const actualizacion = db.prepare(`
      UPDATE users
      SET last_totp_step = ?
      WHERE id = ?
      AND (
        last_totp_step IS NULL
        OR last_totp_step < ?
      )
    `).run(resultado.timeStep, usuario.id, resultado.timeStep);

    if (actualizacion.changes !== 1) {
      return res.status(401).send("Código ya utilizado.");
    }

    const userId = usuario.id;

    // Nueva sesión después de completar ambos factores.
    req.session.regenerate((error) => {
      if (error) return next(error);

      req.session.userId = userId;
      req.session.authState = "authenticated";

      req.session.save((error) => {
        if (error) return next(error);
        res.redirect("/dashboard");
      });
    });

  } catch (error) {
    next(error);
  }
});

module.exports = router;
