import jwt from "jsonwebtoken";
import jwksClient from "jwks-rsa";
import crypto from "crypto";
import dotenv from "dotenv";
import { ApiError } from "./api-error.js";
import { ErrorCodes } from "./constants.js";
import { env } from "../config/env.js";

const generateState = () => {
  return crypto.randomBytes(32).toString("hex");
};

const generateNonce = () => {
  return crypto.randomBytes(32).toString("hex");
};

const getJwksClient = () => {
  return jwksClient({
    jwksUri: env.GOOGLE_JWKS_URL,
    cache: true,
    rateLimit: true,
  });
};

const getSigningKey = async (kid) => {
  const client = getJwksClient();

  return new Promise((resolve, reject) => {
    client.getSigningKey(kid, (err, key) => {
      if (err) {
        console.error("Error getting signing key: ", err);
        return reject(err);
      }
      const signingkey = key.getPublicKey();
      resolve(signingkey);
    });
  });
};

const verifyGoogleToken = async (token) => {
  try {
    const decoded = jwt.decode(token, { complete: true });
    if (!decoded) {
      throw new ApiError(401, "Invalid ID token", {
        code: ErrorCodes.INVALID_ID_TOKEN,
      });
    }

    const kid = decoded.header.kid;
    const signingKey = await getSigningKey(kid);

    const verifiedToken = jwt.verify(token, signingKey, {
      algorithms: ["RS256"],
      audience: env.GOOGLE_CLIENT_ID,
      issuer: ["https://accounts.google.com", "accounts.google.com"],
    });
    return verifiedToken;
  } catch (error) {
    if (error instanceof ApiError) {
      throw error;
    }
    throw new ApiError(401, "Invalid ID token", {
      code: ErrorCodes.INVALID_ID_TOKEN,
    });
  }
};

export { generateNonce, generateState, verifyGoogleToken };
