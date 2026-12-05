
const crypto = require("node:crypto");

function obtenerClave() {
  const valor = process.env.TOTP_ENCRYPTION_KEY;

  if (!valor || !/^[0-9a-fA-F]{64}$/.test(valor)) {
    throw new Error("TOTP_ENCRYPTION_KEY debe tener 64 caracteres hexadecimales.");
  }

  return Buffer.from(valor, "hex");
}

function cifrarSecreto(texto) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv(
    "aes-256-gcm",
    obtenerClave(),
    iv
  );

  const cifrado = Buffer.concat([
    cipher.update(texto, "utf8"),
    cipher.final()
  ]);

  const tag = cipher.getAuthTag();

  return [
    iv.toString("hex"),
    tag.toString("hex"),
    cifrado.toString("hex")
  ].join(":");
}

function descifrarSecreto(valor) {
  const [ivHex, tagHex, cifradoHex] = valor.split(":");

  const decipher = crypto.createDecipheriv(
    "aes-256-gcm",
    obtenerClave(),
    Buffer.from(ivHex, "hex")
  );

  decipher.setAuthTag(Buffer.from(tagHex, "hex"));

  return Buffer.concat([
    decipher.update(Buffer.from(cifradoHex, "hex")),
    decipher.final()
  ]).toString("utf8");
}

module.exports = { cifrarSecreto, descifrarSecreto };
