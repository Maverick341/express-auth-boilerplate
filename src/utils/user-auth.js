import crypto from "node:crypto";
import jwt from "jsonwebtoken";
import { env } from "../config/env.js";

export function generateAccessToken(user) {
  return jwt.sign(
    { _id: user.id, email: user.email, username: user.username },
    env.ACCESS_TOKEN_SECRET,
    { expiresIn: env.ACCESS_TOKEN_EXPIRY },
  );
}

export function generateRefreshToken(user) {
  return jwt.sign(
    { _id: user.id, email: user.email, username: user.username },
    env.REFRESH_TOKEN_SECRET,
    { expiresIn: env.REFRESH_TOKEN_EXPIRY, jwtid: crypto.randomUUID() },
  );
}

export function generateTemporaryToken() {
  const unHashedToken = crypto.randomBytes(20).toString("hex");
  const hashedToken = crypto
    .createHash("sha256")
    .update(unHashedToken)
    .digest("hex");
  const tokenExpiry = new Date(Date.now() + 20 * 60 * 1000);

  return { unHashedToken, hashedToken, tokenExpiry };
}

export function toPublicUserJSON(user) {
  return {
    _id: user.id,
    email: user.email,
    username: user.username,
    isEmailVerified: user.isEmailVerified,
    avatar: { url: user.avatarUrl, localpath: user.avatarLocalpath },
  };
}
