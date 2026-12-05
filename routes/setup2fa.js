
const express = require("express");
const QRCode = require("qrcode");
const crypto = require("node:crypto");

const db = require("../database/db");
const { preparar2FA } = require("../auth/setup2fa");
const { descifrarSecreto } = require("../auth/crypto");
const { verificarCodigo } = require("../auth/totp");

const router = express.Router();

// Solo permitir acceso después de validar la contraseña.
function verificarSesion(req, res, next) {
  if (
    req.session.authState !== "pending_2fa" ||
    !req.session.userId
  ) {
    return res.redirect("/login");
  }

  res.set("Cache-Control", "no-store");
  next();
}

// Mostrar QR y formulario de confirmación.
router.get("/setup-2fa", verificarSesion, async (req, res, next) => {
  try {
    const usuario = db.prepare(
      "SELECT totp_secret FROM users WHERE id = ?"
    ).get(req.session.userId);

    if (!usuario) {
      return res.status(404).send("Usuario no encontrado.");
    }

    if (usuario.totp_secret) {
      return res.redirect("/verify-2fa");
    }

    const configuracion = preparar2FA(req.session.userId);
    const imagenQR = await QRCode.toDataURL(configuracion.uri);

    req.session.setupCsrf ??= crypto.randomBytes(32).toString("hex");

    res.send(`
      <!DOCTYPE html>
      <html lang="es">
      <head>
        <meta charset="UTF-8">
        <meta name="viewport" content="width=device-width, initial-scale=1">
        <title>Configurar 2FA | SecureAccess</title>
      </head>
      <body>
        <h1>SecureAccess 2FA</h1>
        <h2>Configurar segundo factor</h2>

        <p>Escanea este QR con Google Authenticator.</p>

        <img src="${imagenQR}"
             alt="Código QR de configuración"
             width="240" height="240">

        <h3>Confirmar configuración</h3>

        <p>Introduce el código de seis dígitos de tu aplicación.</p>

        <form method="POST" action="/setup-2fa">
          <input type="hidden" name="_csrf"
                 value="${req.session.setupCsrf}">

          <input type="text"
                 name="codigo"
                 inputmode="numeric"
                 autocomplete="one-time-code"
                 pattern="[0-9]{6}"
                 maxlength="6"
                 required>

          <button type="submit">Activar 2FA</button>
        </form>
      </body>
      </html>
    `);
  } catch (error) {
    next(error);
  }
});

// Confirmar el primer código TOTP.
router.post("/setup-2fa", verificarSesion, async (req, res, next) => {
  try {
    if (
      !req.session.setupCsrf ||
      req.body._csrf !== req.session.setupCsrf
    ) {
      return res.status(403).send("Solicitud no válida.");
    }

    const codigo = String(req.body.codigo || "");

    if (!/^\d{6}$/.test(codigo)) {
      return res.status(400).send("Formato de código incorrecto.");
    }

    const usuario = db.prepare(`
      SELECT totp_secret, totp_pending
      FROM users
      WHERE id = ?
    `).get(req.session.userId);

    if (!usuario || usuario.totp_secret || !usuario.totp_pending) {
      return res.status(400).send(
        "No existe una configuración pendiente."
      );
    }

    const secreto = descifrarSecreto(usuario.totp_pending);
    const valido = await verificarCodigo(secreto, codigo);

    if (!valido) {
      return res.status(400).send(
        "Código incorrecto o expirado. Vuelve a intentarlo."
      );
    }

    // Activar el secreto cifrado y eliminar el pendiente.
    db.prepare(`
      UPDATE users
      SET totp_secret = totp_pending,
          totp_pending = NULL
      WHERE id = ? AND totp_secret IS NULL
    `).run(req.session.userId);

    delete req.session.setupCsrf;

    res.send(`
      <h1>¡Segundo factor activado!</h1>
      <p>Google Authenticator está vinculado correctamente.</p>
      <p>El acceso al panel sigue bloqueado hasta
         completar el inicio de sesión con ambos factores.</p>
      <a href="/verify-2fa">Continuar</a>
    `);
  } catch (error) {
    next(error);
  }
});

module.exports = router;
