import "dotenv/config";
import express = require("express");
import jwt = require("jsonwebtoken");
import { pool } from "./db";

export const requireAuth: express.RequestHandler = (req, res, next) => {
  const authorization = req.headers.authorization;
  const secret = process.env.JWT_SECRET;

  if (!secret) {
    res.status(500).json({ message: "Server authentication is not configured." });
    return;
  }

  if (!authorization?.startsWith("Bearer ")) {
    res.status(401).json({ message: "Please log in." });
    return;
  }

  try {
    const token = authorization.slice("Bearer ".length);
    const decoded = jwt.verify(token, secret) as jwt.JwtPayload;

    if (typeof decoded.userId !== "number") {
      res.status(401).json({ message: "Invalid login token." });
      return;
    }

    res.locals.userId = decoded.userId;
    next();
  } catch {
    res.status(401).json({ message: "Invalid or expired login token." });
  }
};

export const requireAdmin: express.RequestHandler = async (_req, res, next) => {
  const userId = res.locals.userId;

  if (typeof userId !== "number") {
    res.status(401).json({ message: "Please log in." });
    return;
  }

  try {
    const result = await pool.query(
      "SELECT role FROM users WHERE id = $1",
      [userId]
    );

    if (!result.rows[0]) {
      res.status(401).json({ message: "User account was not found." });
      return;
    }

    if (result.rows[0].role !== "admin") {
      res.status(403).json({ message: "Administrator access required." });
      return;
    }

    next();
  } catch (error) {
    console.error("Role check failed:", error);
    res.status(500).json({ message: "Could not check account permissions." });
  }
};