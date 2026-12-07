require("dotenv/config");

const { Pool } = require("pg") as typeof import("pg");

const password = process.env.DB_PASSWORD;

if (!password) {
  throw new Error("DB_PASSWORD is missing. Check that backend/.env exists and is named exactly .env");
}

const pool = new Pool({
  host: process.env.DB_HOST ?? "localhost",
  port: Number(process.env.DB_PORT ?? 5432),
  database: process.env.DB_NAME ?? "Smart_Campus",
  user: process.env.DB_USER ?? "postgres",
  password,
});

module.exports = { pool };