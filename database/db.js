
const Database = require("better-sqlite3");
const path = require("path");

// Crear o abrir la base de datos local.
const db = new Database(
  path.join(__dirname, "secureaccess.db")
);

// Activar claves foráneas y modo WAL.
db.pragma("foreign_keys = ON");
db.pragma("journal_mode = WAL");

// Crear tabla de usuarios si todavía no existe.
db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    email TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    totp_secret TEXT,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
  );
`);


 // Campo para almacenar temporalmente un secreto TOTP
 // mientras el usuario configura su autenticador.

const columnas = db.prepare(
  "PRAGMA table_info(users)"
).all();

const existePendiente = columnas.some(
  columna => columna.name === "totp_pending"
);

if (!existePendiente) {
  db.exec(
    "ALTER TABLE users ADD COLUMN totp_pending TEXT"
  );
}

const columnasTOTP = db.prepare("PRAGMA table_info(users)").all();

if (!columnasTOTP.some(c => c.name === "last_totp_step")) {
  db.exec(`
    ALTER TABLE users
    ADD COLUMN last_totp_step INTEGER
  `);
}

module.exports = db;
