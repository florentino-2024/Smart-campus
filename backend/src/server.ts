import express = require("express");
import { pool } from "./db";
import cors = require("cors");
import dotenv = require("dotenv");
import authRouter = require("./auth");
import { requireAuth, requireAdmin } from "./authMiddleware";

dotenv.config();

const app = express();
app.use(cors());
app.use(express.json());
app.use("/api/auth", authRouter);

app.get("/api/admin/check", requireAuth, requireAdmin, (_req, res) => {
  res.json({ message: "Administrator access granted." });
});

app.get("/health", (_req, res) => {
  res.json({ status: "ok" });
});

app.get("/health/db", async (_req, res) => {
  try {
    const result = await pool.query(
      "SELECT current_database() AS database, NOW() AS time"
    );

    res.json({ status: "ok", ...result.rows[0] });
  } catch (error) {
    console.error("Database connection failed:", error);
    res.status(500).json({
      status: "error",
      message: "Database connection failed",
    });
  }
});

const port = Number(process.env.PORT ?? 3000);

app.listen(port, () => {
  console.log(`API running on http://localhost:${port}`);
});