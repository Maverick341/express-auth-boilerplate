import { Prisma } from "../generated/prisma/client.ts";
import { ErrorCodes } from "../utils/constants.js";
import { env } from "../config/env.js";
import { ApiError } from "../utils/api-error.js";
import getErrorMessage from "../utils/getErrorMessage.js";

function uniqueUserConflict(err, route) {
  const isGoogleSignup = route === "/google/completeOAuth";
  if (isGoogleSignup || route === "/github/callback") {
    const constraint = err.meta?.driverAdapterError?.cause?.constraint;
    const fields = constraint?.fields ?? err.meta?.target;
    const index = constraint?.index ?? err.meta?.target;
    if (index === "users_email_key" || (Array.isArray(fields) && fields.includes("email"))) {
      return new ApiError(409, "An account already exists for this email. Sign in using your existing method.", {
        code: ErrorCodes.OAUTH_ACCOUNT_EXISTS,
      });
    }
    if (index === "users_username_key" || (Array.isArray(fields) && fields.includes("username"))) {
      return new ApiError(409, "Username already taken", {
        code: ErrorCodes.USER_ALREADY_EXISTS,
      });
    }
  }
  return new ApiError(isGoogleSignup ? 409 : 400, "User with email or username already exists", {
    code: ErrorCodes.USER_ALREADY_EXISTS,
  });
}

function errorHandler(err, req, res, next) {
  // If headers are already sent, delegate to the default Express error handler
  if (res.headersSent) {
    return next(err);
  }

  if (err instanceof Prisma.PrismaClientKnownRequestError) {
    if (err.code === "P2002") {
      err = uniqueUserConflict(err, req.route?.path);
    } else if (err.code === "P2025") {
      err = new ApiError(400, "User not found", { code: ErrorCodes.USER_NOT_FOUND });
    }
  }

  if (err instanceof ApiError) {
    res.status(err.statusCode).json({
      success: err.success,
      message: err.message,
      code: err.code || "INTERNAL_SERVER_ERROR",
      ...((env.NODE_ENV !== "production") && { stack: err.stack }),
      ...(err.errors && err.errors.length > 0 && { errors: err.errors }),
    });
    return;
  }

  const statusCode = err.statusCode || 500;

  res.status(statusCode).json({
    success: false,
    message: getErrorMessage(err) || "An error occured. Please view logs for more details.",
    code: "INTERNAL_SERVER_ERROR",
    ...(env.NODE_ENV !== "production" && { stack: err.stack }),
  });
}

export default errorHandler;
