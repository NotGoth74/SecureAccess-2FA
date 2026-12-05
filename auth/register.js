
const argon2 = require("argon2");
const db = require("../database/db");

async function registrarUsuario(email, password) {
  // Normalizar el correo.
  const correo = String(email || "").trim().toLowerCase();

  // Validaciones básicas.
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(correo)) {
    throw new Error("Introduce un correo electrónico válido.");
  }

  if (typeof password !== "string" || password.length < 12) {
    throw new Error("La contraseña debe tener al menos 12 caracteres.");
  }

  // Comprobar que el correo no esté registrado.
  const existente = db
    .prepare("SELECT id FROM users WHERE email = ?")
    .get(correo);

  if (existente) {
    throw new Error("No se pudo completar el registro con ese correo.");
  }

  // Proteger la contraseña con Argon2id.
  const passwordHash = await argon2.hash(password, {
    type: argon2.argon2id
  });

  // Guardar el nuevo usuario.
  const resultado = db
    .prepare("INSERT INTO users (email, password_hash) VALUES (?, ?)")
    .run(correo, passwordHash);

  return {
    id: resultado.lastInsertRowid.toString(),
    email: correo
  };
}

module.exports = { registrarUsuario };
