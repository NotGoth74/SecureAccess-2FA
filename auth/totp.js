
const {
  generateSecret,
  generate,
  verify,
  generateURI
} = require("otplib");

// Crear un secreto único para cada usuario.
function crearSecreto() {
  return generateSecret();
}

// Crear el enlace que utilizará el código QR.
function crearURI(email, secreto) {
  return generateURI({
    issuer: "SecureAccess 2FA",
    label: email,
    secret: secreto
  });
}

// Generar un código temporal de prueba.
async function generarCodigo(secreto) {
  return await generate({ secret: secreto });
}

// Comprobar un código introducido por el usuario.
async function verificarCodigo(secreto, codigo) {
  if (!/^\d{6}$/.test(String(codigo))) {
    return false;
  }

  const resultado = await verify({
    secret: secreto,
    token: String(codigo)
  });

  return resultado.valid;
}

module.exports = {
  crearSecreto,
  crearURI,
  generarCodigo,
  verificarCodigo
};
