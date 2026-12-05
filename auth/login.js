
const argon2 = require("argon2");
const db = require("../database/db");

async function iniciarSesion(email, password) {
  const correo = String(email || "").trim().toLowerCase();

  // Buscar al usuario por correo electrónico.
  const usuario = db.prepare(
    "SELECT id, email, password_hash FROM users WHERE email = ?"
  ).get(correo);

  // No revelar si el correo existe o no.
  if (!usuario || typeof password !== "string") {
    return null;
  }

  // Comparar la contraseña con el hash almacenado.
  const passwordValida = await argon2.verify(
    usuario.password_hash,
    password
  );

  if (!passwordValida) {
    return null;
  }

  // Credenciales correctas.
  // Todavía NO se concede acceso al dashboard.
  return {
    id: usuario.id,
    email: usuario.email,
    estado: "pending_2fa"
  };
}

module.exports = { iniciarSesion };
