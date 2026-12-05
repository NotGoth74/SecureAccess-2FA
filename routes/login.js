
const express = require("express");
const path = require("path");
const { iniciarSesion } = require("../auth/login");

const router = express.Router();

router.get("/login", (req, res) => {
  res.sendFile(path.join(__dirname, "../views/login.html"));
});

router.post("/login", async (req, res, next) => {
  try {
    const usuario = await iniciarSesion(
      req.body.email,
      req.body.password
    );

    if (!usuario) {
      return res.status(401).send(
        "Correo o contraseña incorrectos."
      );
    }

    // Renovar el identificador de sesión.
    req.session.regenerate((error) => {
      if (error) return next(error);

      req.session.userId = usuario.id;
      req.session.authState = "pending_2fa";

      req.session.save((error) => {
        if (error) return next(error);
        res.redirect("/verify-2fa");
      });
    });
  } catch (error) {
    next(error);
  }
});

module.exports = router;
