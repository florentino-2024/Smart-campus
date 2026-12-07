import "dotenv/config";
import express = require("express");
import bcrypt = require("bcrypt");
import jwt = require("jsonwebtoken");
import { pool } from "./db";
import { requireAuth } from "./authMiddleware";

const router = express.Router();

function getJwtSecret(): string {
  const secret = process.env.JWT_SECRET;

  if (!secret) {
    throw new Error("JWT_SECRET is missing from backend/.env");
  }

  return secret;
}

router.post("/register", async (req, res) => {
  const { name, email, password, interests } = req.body;

  if (
    typeof name !== "string" ||
    name.trim().length === 0 ||
    name.trim().length > 100 ||
    typeof email !== "string" ||
    !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email.trim()) ||
    email.trim().length > 150 ||
    typeof password !== "string" ||
    password.length < 8 ||
    !Array.isArray(interests) ||
    interests.length === 0 ||
    !interests.every(
      (interest: unknown) =>
        typeof interest === "string" && interest.trim().length > 0
    )
  ) {
    return res.status(400).json({
      message:
        "Enter a name, valid email, password of at least 8 characters, and at least one interest.",
    });
  }

  const categories = [
    ...new Set(
      interests.map((interest: string) => interest.trim()).filter(Boolean)
    ),
  ];
  const normalizedEmail = email.trim().toLowerCase();

  let client: any;

  try {
    const secret = getJwtSecret();
    const passwordHash = await bcrypt.hash(password, 12);

    client = await pool.connect();
    await client.query("BEGIN");

    const userResult = await client.query(
      `INSERT INTO users (name, email, password_hash)
       VALUES ($1, $2, $3)
       RETURNING id, name, email, role`,
      [name.trim(), normalizedEmail, passwordHash]
    );

    const user = userResult.rows[0];

    for (const category of categories) {
      await client.query(
        `INSERT INTO user_interests (user_id, category)
         VALUES ($1, $2)`,
        [user.id, category]
      );
    }

    await client.query("COMMIT");

    const token = jwt.sign({ userId: user.id }, secret, {
      expiresIn: "2h",
    });

    return res.status(201).json({
      token,
      user,
    });
  } catch (error: any) {
    if (client) {
      await client.query("ROLLBACK");
    }

    if (error.code === "23505") {
      return res.status(409).json({ message: "That email is already registered." });
    }

    console.error("Registration failed:", error);
    return res.status(500).json({ message: "Registration failed." });
  } finally {
    if (client) {
      client.release();
    }
  }
});

router.post("/login", async (req, res) => {
  const { email, password } = req.body;

  if (typeof email !== "string" || typeof password !== "string") {
    return res.status(400).json({ message: "Enter your email and password." });
  }

  try {
    const secret = getJwtSecret();

    const result = await pool.query(
      `SELECT id, name, email, password_hash, role
       FROM users
       WHERE email = $1`,
      [email.trim().toLowerCase()]
    );

    const user = result.rows[0];

    if (!user || !(await bcrypt.compare(password, user.password_hash))) {
      return res.status(401).json({ message: "Email or password is incorrect." });
    }

    const token = jwt.sign({ userId: user.id }, secret, {
      expiresIn: "2h",
    });

    return res.json({
      token,
      user: {
        id: user.id,
        name: user.name,
        email: user.email,
        role: user.role,
      },
    });
  } catch (error) {
    console.error("Login failed:", error);
    return res.status(500).json({ message: "Login failed." });
  }
});

router.get("/me", requireAuth, async (_req, res) => {
  try {
    const result = await pool.query(
      "SELECT id, name, email, role FROM users WHERE id = $1",
      [res.locals.userId]
    );

    if (!result.rows[0]) {
      return res.status(404).json({ message: "User account was not found." });
    }

    return res.json({ user: result.rows[0] });
  } catch (error) {
    console.error("Profile lookup failed:", error);
    return res.status(500).json({ message: "Could not load the profile." });
  }
});

export = router;