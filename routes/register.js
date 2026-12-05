
const express = require("express");
const { registrarUsuario } = require("../auth/register");

const router = express.Router();

// Mostrar formulario.
router.get("/register", (req, res) => {
  res.sendFile("register.html", {
    root: require("path").join(__dirname, "../views")
  });
});

// Procesar registro.
router.post("/register", async (req, res) => {
  try {
    const usuario = await registrarUsuario(
      req.body.email,
      req.body.password
    );

    res.status(201).send(
      `Usuario ${usuario.email} registrado correctamente.`
    );
  } catch (error) {
    res.status(400).send(error.message);
  }
});

module.exports = router;
