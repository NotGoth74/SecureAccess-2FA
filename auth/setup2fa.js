
const db = require("../database/db");
const { crearSecreto, crearURI } = require("./totp");
const { cifrarSecreto, descifrarSecreto } = require("./crypto");

// Preparar la configuración del segundo factor.
function preparar2FA(userId) {
  const usuario = db.prepare(`
    SELECT id, email, totp_secret, totp_pending
    FROM users
    WHERE id = ?
  `).get(userId);

  if (!usuario) {
    throw new Error("Usuario no encontrado.");
  }

  // Evitar generar otra configuración si ya existe 2FA.
  if (usuario.totp_secret) {
    throw new Error("El segundo factor ya está configurado.");
  }

  let secreto;

  if (usuario.totp_pending) {
    // Recuperar una configuración pendiente.
    secreto = descifrarSecreto(usuario.totp_pending);
  } else {
    // Generar un secreto nuevo y almacenarlo cifrado.
    secreto = crearSecreto();

    db.prepare(`
      UPDATE users
      SET totp_pending = ?
      WHERE id = ?
    `).run(cifrarSecreto(secreto), userId);
  }

  return {
    email: usuario.email,
    uri: crearURI(usuario.email, secreto)
  };
}

module.exports = { preparar2FA };
