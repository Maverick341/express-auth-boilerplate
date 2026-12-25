import crypto from "crypto";
import jwt from "jsonwebtoken";
import axios from "axios";
import { asyncHandler } from "../utils/async-handler.js";
import bcrypt from "bcryptjs";
import { db } from "../db/db-connect.js";
import { Role } from "../generated/prisma/enums.ts";
import {
  generateAccessToken,
  generateRefreshToken,
  generateTemporaryToken,
  toPublicUserJSON,
} from "../utils/user-auth.js";
import {
  sendMail,
  emailVerificationMailGenContent,
  resetPasswordMailGenContent,
} from "../utils/mail.js";
import { ApiError } from "../utils/api-error.js";
import { ErrorCodes } from "../utils/constants.js";
import { ApiResponse } from "../utils/api-response.js";
import {
  generateNonce,
  generateState,
  verifyGoogleToken,
} from "../utils/authUtils.js";
import { uploadOnCloudinary } from "../utils/cloudinary.js";
import { env } from "../config/env.js";

const registerUser = asyncHandler(async (req, res) => {
  const { fullname, email, username, password } = req.body;

  const { unHashedToken, hashedToken, tokenExpiry } = generateTemporaryToken();
  const user = await db.user.create({
    data: {
      fullname,
      username,
      email: email.trim().toLowerCase(),
      password,
      emailVerificationToken: hashedToken,
      emailVerificationTokenExpiry: tokenExpiry,
    },
  });

  const verificationUrl = new URL(
    `/api/v1/auth/verifyEmail/${unHashedToken}`,
    env.BASE_URL,
  ).href;

  await sendMail({
    email: user.email,
    subject: "Verify your email",
    mailGenContent: emailVerificationMailGenContent(
      user.username,
      verificationUrl,
    ),
  });

  const response = new ApiResponse(
    201,
    toPublicUserJSON(user),
    "User registered successfully. Please verify your email now.",
  );

  return res.status(response.statusCode).json(response);
});

const loginUser = asyncHandler(async (req, res) => {
  const { email, password } = req.body;

  if (!email || !password) {
    throw new ApiError(400, "All fields are required", {
      code: ErrorCodes.MISSING_FIELDS,
    });
  }

  const user = await db.user.findUnique({
    where: { email: email.trim().toLowerCase() },
  });

  if (!user) {
    throw new ApiError(400, "Invalid email or password", {
      code: ErrorCodes.INVALID_CREDENTIALS,
    });
  }

  if (!user.isEmailVerified) {
    throw new ApiError(400, "User not verified", {
      code: ErrorCodes.USER_NOT_VERIFIED,
    });
  }

  const isMatch =
    user.password && (await bcrypt.compare(password, user.password));

  if (!isMatch) {
    throw new ApiError(400, "Invalid password", {
      code: ErrorCodes.PASSWORDS_DO_NOT_MATCH,
    });
  }

  const accessToken = generateAccessToken(user);
  const refreshToken = generateRefreshToken(user);

  await db.user.update({
    where: { id: user.id },
    data: { refreshToken },
  });

  res.cookie("accessToken", accessToken, {
    httpOnly: true,
    secure: true,
    maxAge: 3600000,
  });

  res.cookie("refreshToken", refreshToken, {
    httpOnly: true,
    secure: true,
    maxAge: 86400000,
  });

  const response = new ApiResponse(
    201,
    toPublicUserJSON(user),
    "Login successful",
  );

  return res.status(response.statusCode).json(response);
});

const logoutUser = asyncHandler(async (req, res) => {
  const token = req.cookies.refreshToken;
  if (!token) {
    throw new ApiError(401, "Not logged in", {
      code: ErrorCodes.LOGOUT_FAILED,
    });
  }

  let decoded;
  try {
    decoded = jwt.verify(token, env.REFRESH_TOKEN_SECRET);
  } catch {
    throw new ApiError(401, "Unauthorized Access", {
      code: ErrorCodes.UNAUTHORIZED_ACCESS,
    });
  }

  if (typeof decoded?._id !== "string") {
    throw new ApiError(401, "Unauthorized Access", {
      code: ErrorCodes.UNAUTHORIZED_ACCESS,
    });
  }

  await db.user.updateMany({
    where: { id: decoded._id, refreshToken: token },
    data: { refreshToken: null },
  });

  res.cookie("accessToken", "", {
    httpOnly: true,
  });

  res.cookie("refreshToken", "", {
    httpOnly: true,
  });

  const response = new ApiResponse(201, undefined, "Logged out successfully");

  return res.status(response.statusCode).json(response);
});

const verifyEmail = asyncHandler(async (req, res) => {
  const { token } = req.params;

  if (!token) {
    throw new ApiError(400, "Token is missing", {
      code: ErrorCodes.TOKEN_MISSING,
    });
  }

  const hashedToken = crypto.createHash("sha256").update(token).digest("hex");

  const [user] = await db.user.updateManyAndReturn({
    where: {
      emailVerificationToken: hashedToken,
      emailVerificationTokenExpiry: { gt: new Date() },
    },
    data: {
      isEmailVerified: true,
      emailVerificationToken: null,
      emailVerificationTokenExpiry: null,
    },
  });

  if (!user) {
    throw new ApiError(400, "Invalid Token", {
      code: ErrorCodes.TOKEN_INVALID,
    });
  }

  const response = new ApiResponse(
    201,
    toPublicUserJSON(user),
    "User account is verified",
  );

  return res.status(response.statusCode).json(response);
});

const resendVerificationEmail = asyncHandler(async (req, res) => {
  const { email } = req.body;

  const user = await db.user.findUnique({
    where: { email: email.trim().toLowerCase() },
  });
  if (!user) {
    throw new ApiError(
      400,
      "Account not found. Please verify your email or sign in again",
      {
        code: ErrorCodes.USER_NOT_FOUND,
      },
    );
  }

  if (user.isEmailVerified) {
    return res.status(200).json(
      new ApiResponse(
        200,
        {
          isEmailVerified: user.isEmailVerified,
        },
        "Your email is already verified. Please log in",
      ),
    );
  }

  const { unHashedToken, hashedToken, tokenExpiry } = generateTemporaryToken();
  const { count } = await db.user.updateMany({
    where: { id: user.id, isEmailVerified: false },
    data: {
      emailVerificationToken: hashedToken,
      emailVerificationTokenExpiry: tokenExpiry,
    },
  });
  if (!count) {
    return res
      .status(200)
      .json(
        new ApiResponse(
          200,
          { isEmailVerified: true },
          "Your email is already verified. Please log in",
        ),
      );
  }

  const verificationUrl = new URL(
    `/api/v1/auth/verifyEmail/${unHashedToken}`,
    env.BASE_URL,
  ).href;

  await sendMail({
    email: user.email,
    subject: "Verify your email",
    mailGenContent: emailVerificationMailGenContent(
      user.username,
      verificationUrl,
    ),
  });

  const response = new ApiResponse(
    201,
    toPublicUserJSON(user),
    "Verification email sent successfully, check your registered email inbox",
  );

  return res.status(response.statusCode).json(response);
});

const refreshAccessToken = asyncHandler(async (req, res) => {
  const refreshToken = req.cookies?.refreshToken;
  if (!refreshToken) {
    throw new ApiError(401, "No refresh token", {
      code: ErrorCodes.REFRESH_TOKEN_MISSING,
    });
  }

  let decoded;
  try {
    decoded = jwt.verify(refreshToken, env.REFRESH_TOKEN_SECRET);
  } catch (error) {
    throw new ApiError(403, "Invalid or expired refresh token", {
      code: ErrorCodes.REFRESH_TOKEN_INVALID,
    });
  }

  if (typeof decoded?._id !== "string") {
    throw new ApiError(403, "Invalid or expired refresh token", {
      code: ErrorCodes.REFRESH_TOKEN_INVALID,
    });
  }
  const user = await db.user.findUnique({ where: { id: decoded._id } });

  if (!user) {
    throw new ApiError(404, "User not found", {
      code: ErrorCodes.USER_NOT_FOUND,
    });
  }

  const newAccessToken = generateAccessToken(user);
  const newRefreshToken = generateRefreshToken(user);

  const { count } = await db.user.updateMany({
    where: { id: user.id, refreshToken },
    data: { refreshToken: newRefreshToken },
  });
  if (!count) {
    throw new ApiError(401, "Refresh token is expired or used", {
      code: ErrorCodes.REFRESH_TOKEN_EXPIRED,
    });
  }

  const options = {
    httpOnly: true,
    secure: true,
    sameSite: "none",
  };

  res.cookie("accessToken", newAccessToken, options);
  res.cookie("refreshToken", newRefreshToken, options);

  const response = new ApiResponse(
    201,
    { newAccessToken, newRefreshToken },
    "Tokens refreshed",
  );

  return res.status(response.statusCode).json(response);
});

const forgotPasswordRequest = asyncHandler(async (req, res) => {
  const { email } = req.body;

  const user = await db.user.findUnique({
    where: { email: email.trim().toLowerCase() },
  });
  if (!user) {
    throw new ApiError(401, "Invalid Email. No user found", {
      code: ErrorCodes.USER_NOT_FOUND,
    });
  }

  const { unHashedToken, hashedToken, tokenExpiry } = generateTemporaryToken();
  await db.user.update({
    where: { id: user.id },
    data: {
      forgotPasswordToken: hashedToken,
      forgotPasswordTokenExpiry: tokenExpiry,
    },
  });

  const passwordResetUrl = new URL(
    `/api/v1/auth/resetPassword/${unHashedToken}`,
    env.BASE_URL,
  ).href;

  await sendMail({
    email: user.email,
    subject: "Password Reset Link",
    mailGenContent: resetPasswordMailGenContent(
      user.username,
      passwordResetUrl,
    ),
  });

  const response = new ApiResponse(
    201,
    toPublicUserJSON(user),
    "Reset password email sent. Please check your inbox.",
  );

  return res.status(response.statusCode).json(response);
});

const changeCurrentPassword = asyncHandler(async (req, res) => {
  const { token } = req.params;

  const { password, confPassword } = req.body;

  if (password !== confPassword) {
    console.log("No match");
    throw new ApiError(400, "Passwords do not match", {
      code: ErrorCodes.PASSWORDS_DO_NOT_MATCH,
    });
  }

  if (!token) {
    console.log("Token missing");
    throw new ApiError(400, "Token is missing", {
      code: ErrorCodes.TOKEN_MISSING,
    });
  }

  const hashedToken = crypto.createHash("sha256").update(token).digest("hex");

  const [user] = await db.user.updateManyAndReturn({
    where: {
      forgotPasswordToken: hashedToken,
      forgotPasswordTokenExpiry: { gt: new Date() },
    },
    data: {
      password,
      refreshToken: null,
      forgotPasswordToken: null,
      forgotPasswordTokenExpiry: null,
    },
  });

  if (!user) {
    throw new ApiError(400, "Invalid or expired token", {
      code: ErrorCodes.TOKEN_INVALID,
    });
  }

  const response = new ApiResponse(
    201,
    toPublicUserJSON(user),
    "Password changed successfully",
  );

  return res.status(response.statusCode).json(response);
});

const getCurrentUser = asyncHandler(async (req, res) => {
  const targetUserId = req.params.userId || req.user.id;

  if (req.params.userId && req.user.role !== Role.ADMIN) {
    throw new ApiError(403, "Forbidden: You cannot view this user's data", {
      code: ErrorCodes.UNAUTHORIZED_ACCESS,
    });
  }

  const user = await db.user.findUnique({ where: { id: targetUserId } });

  if (!user) {
    throw new ApiError(400, "User not found", {
      code: ErrorCodes.USER_NOT_FOUND,
    });
  }

  const response = new ApiResponse(
    201,
    toPublicUserJSON(user),
    "Current User Shown",
  );

  return res.status(response.statusCode).json(response);
});

const updateAccountDetails = asyncHandler(async (req, res) => {
  const { username, fullname } = req.body;

  const targetUserId = req.params.userId || req.user.id;

  if (!username || !fullname) {
    throw new ApiError(400, "All fields are required", {
      code: ErrorCodes.MISSING_FIELDS,
    });
  }

  if (req.params.userId && req.user.role !== Role.ADMIN) {
    throw new ApiError(403, "Forbidden: Not authorized to update this user", {
      code: ErrorCodes.UNAUTHORIZED_ACCESS,
    });
  }

  const updatedUser = await db.user.update({
    where: { id: targetUserId },
    data: { username, fullname },
  });

  return res
    .status(200)
    .json(
      new ApiResponse(
        200,
        toPublicUserJSON(updatedUser),
        "Account details updated successfully",
      ),
    );
});

const updateUserAvatar = asyncHandler(async (req, res) => {
  const avatarLocalPath = req.file?.path;

  if (!avatarLocalPath) {
    throw new ApiError(400, "Avatar file is missing", {
      code: ErrorCodes.AVATAR_FILE_PATH_NOT_FOUND,
    });
  }

  const avatar = await uploadOnCloudinary(avatarLocalPath);

  const user = await db.user.update({
    where: { id: req.user.id },
    data: { avatarUrl: avatar.url },
  });

  return res
    .status(200)
    .json(
      new ApiResponse(
        200,
        toPublicUserJSON(user),
        "Avatar image updated successfully",
      ),
    );
});

const googleCookieOptions = {
  httpOnly: true,
  secure: env.NODE_ENV === "production",
  sameSite: "lax",
};

function setGoogleSessionCookies(res, { accessToken, refreshToken }) {
  res.cookie("accessToken", accessToken, {
    ...googleCookieOptions,
    maxAge: 3600000,
  });
  res.cookie("refreshToken", refreshToken, {
    ...googleCookieOptions,
    maxAge: 86400000,
  });
}

const googleLogin = asyncHandler(async (req, res) => {
  const token = req.cookies.accessToken;
  if (token) {
    throw new ApiError(
      409,
      "You're already logged in. Logout before logging in again",
      {
        code: ErrorCodes.ALREADY_LOGGED_IN,
      },
    );
  }

  const state = generateState();
  const nonce = generateNonce();

  // Store state and nonce in session cookies
  res.cookie("oauth_state", state, {
    ...googleCookieOptions,
    maxAge: 600000,
  });
  res.cookie("oauth_nonce", nonce, {
    ...googleCookieOptions,
    maxAge: 600000,
  });

  const params = new URLSearchParams({
    client_id: env.GOOGLE_CLIENT_ID,
    redirect_uri: env.GOOGLE_REDIRECT_URI,
    response_type: "code",
    scope: "email profile openid",
    state,
    nonce,
  });
  return res.redirect(`https://accounts.google.com/o/oauth2/v2/auth?${params.toString()}`);
});

const googleCallback = asyncHandler(async (req, res) => {
  const { code, state, error } = req.query;
  const savedState = req.cookies.oauth_state;
  const savedNonce = req.cookies.oauth_nonce;

  res.clearCookie("oauth_state", googleCookieOptions);
  res.clearCookie("oauth_nonce", googleCookieOptions);

  if (!state || !savedState || state !== savedState) {
    throw new ApiError(401, "Invalid state parameter", {
      code: ErrorCodes.INVALID_OAUTH_STATE,
    });
  }

  if (error || typeof code !== "string" || !code.trim()) {
    throw new ApiError(
      400,
      error ? "Google sign-in was denied" : "Missing Google authorization code",
      { code: ErrorCodes.INVALID_AUTH_CODE },
    );
  }

  // Exchange code for Google tokens
  const tokenResponse = await axios.post(
    "https://oauth2.googleapis.com/token",
    null,
    {
      params: {
        client_id: env.GOOGLE_CLIENT_ID,
        client_secret: env.GOOGLE_CLIENT_SECRET,
        redirect_uri: env.GOOGLE_REDIRECT_URI,
        code,
        grant_type: "authorization_code",
      },
    },
  );

  const { id_token } = tokenResponse.data;
  if (!id_token) {
    throw new ApiError(400, "Missing ID token from Google", {
      code: ErrorCodes.MISSING_ID_TOKEN,
    });
  }

  const decodedToken = await verifyGoogleToken(id_token);
  if (!decodedToken) {
    throw new ApiError(401, "Invalid ID token", {
      code: ErrorCodes.INVALID_ID_TOKEN,
    });
  }

  if (!decodedToken.nonce || decodedToken.nonce !== savedNonce) {
    throw new ApiError(401, "Invalid nonce parameter", {
      code: ErrorCodes.INVALID_NONCE,
    });
  }

  const { sub: googleId, email: googleEmail, email_verified } = decodedToken;
  if (typeof googleId !== "string" || !googleId.trim()) {
    throw new ApiError(401, "Invalid ID token", {
      code: ErrorCodes.INVALID_ID_TOKEN,
    });
  }

  const user = await db.user.findUnique({ where: { googleId } });
  if (!user) {
    const email = typeof googleEmail === "string" ? googleEmail.trim().toLowerCase() : "";
    if (email_verified !== true || !email) {
      throw new ApiError(
        400,
        "Verify an email address on Google before signing up",
        { code: ErrorCodes.OAUTH_VERIFIED_EMAIL_REQUIRED },
      );
    }

    if (await db.user.findUnique({ where: { email } })) {
      throw new ApiError(
        409,
        "An account already exists for this email. Sign in using your existing method.",
        { code: ErrorCodes.OAUTH_ACCOUNT_EXISTS },
      );
    }

    const tempToken = jwt.sign(
      {
        googleId,
        email,
        emailVerified: true,
        name: decodedToken.name,
        url: decodedToken.picture?.replace(/=s\d+-c$/, "=s256-c"),
      },
      env.TEMP_TOKEN_SECRET,
      { expiresIn: "5m" },
    );

    res.cookie("tempToken", tempToken, {
      ...googleCookieOptions,
      maxAge: 5 * 60 * 1000,
    });

    return res.redirect(`${env.CLIENT_URL}/complete-profile`);
  }

  const accessToken = generateAccessToken(user);
  const refreshToken = generateRefreshToken(user);
  await db.user.update({
    where: { id: user.id },
    data: { refreshToken },
  });

  setGoogleSessionCookies(res, { accessToken, refreshToken });
  return res.redirect(new URL("/", env.CLIENT_URL).href);
});

const completeGoogleSignup = asyncHandler(async (req, res) => {
  const username = typeof req.body.username === "string"
    ? req.body.username.trim().toLowerCase()
    : "";
  const { email, emailVerified, googleId, name, url } = req.tempUser;

  if (emailVerified !== true) {
    throw new ApiError(401, "Restart Google sign-in to verify your email", {
      code: ErrorCodes.OAUTH_VERIFIED_EMAIL_REQUIRED,
    });
  }

  if (!username) {
    throw new ApiError(400, "Username is required", {
      code: ErrorCodes.MISSING_FIELDS,
    });
  }

  if (await db.user.findUnique({ where: { username }, select: { id: true } })) {
    throw new ApiError(409, "Username already taken", {
      code: ErrorCodes.USER_ALREADY_EXISTS,
    });
  }

  const account = {
    id: crypto.randomUUID(),
    email: email.trim().toLowerCase(),
    username,
  };
  const accessToken = generateAccessToken(account);
  const refreshToken = generateRefreshToken(account);
  const user = await db.user.create({
    data: {
      ...account,
      googleId,
      isEmailVerified: true,
      fullname: name,
      avatarUrl: url,
      refreshToken,
    },
  });

  res.clearCookie("tempToken", googleCookieOptions);
  setGoogleSessionCookies(res, { accessToken, refreshToken });

  return res
    .status(201)
    .json({ message: "Signup completed", user: toPublicUserJSON(user) });
});

const githubLogin = asyncHandler(async (req, res) => {
  const token = req.cookies.accessToken;
  if (token) {
    throw new ApiError(
      401,
      "Already logged in. Logout before logging in again",
      {
        code: ErrorCodes.OAUTH_LOGIN_FAILED,
      },
    );
  }

  const state = generateState();
  res.cookie("oauth_state", state, {
    httpOnly: true,
    maxAge: 600000,
    sameSite: "lax",
  });

  const githubAuthUrl = `https://github.com/login/oauth/authorize?client_id=${env.GITHUB_CLIENT_ID}&redirect_uri=${env.GITHUB_REDIRECT_URI}&scope=user:email&state=${state}`;

  res.redirect(githubAuthUrl);
});

const githubCallback = asyncHandler(async (req, res) => {
  const { code, state } = req.query;
  const savedState = req.cookies.oauth_state;
  res.clearCookie("oauth_state");

  if (!state || !savedState || state !== savedState) {
    throw new ApiError(401, "Invalid state parameter", {
      code: ErrorCodes.INVALID_OAUTH_STATE,
    });
  }

  // Exchange code for access token
  const tokenResponse = await axios.post(
    "https://github.com/login/oauth/access_token",
    {
      client_id: env.GITHUB_CLIENT_ID,
      client_secret: env.GITHUB_CLIENT_SECRET,
      code,
      redirect_uri: env.GITHUB_REDIRECT_URI,
    },
    {
      headers: {
        Accept: "application/json",
      },
    },
  );

  const githubAccessToken = tokenResponse.data.access_token;
  if (!githubAccessToken) {
    throw new ApiError(401, "No access token received from GitHub", {
      code: ErrorCodes.OAUTH_NO_ACCESS_TOKEN,
    });
  }

  // Get user info from GitHub
  const userInfo = await axios.get("https://api.github.com/user", {
    headers: {
      Authorization: `Bearer ${githubAccessToken}`,
    },
  });

  const { id, login, name, avatar_url } = userInfo.data ?? {};
  if (!Number.isSafeInteger(id) || id <= 0) {
    throw new ApiError(401, "Invalid GitHub user ID", {
      code: ErrorCodes.OAUTH_LOGIN_FAILED,
    });
  }
  const githubId = String(id);
  const existingUser = await db.user.findUnique({ where: { githubId } });
  let account = existingUser;

  if (!account) {
    const emails = await axios.get("https://api.github.com/user/emails", {
      headers: {
        Authorization: `Bearer ${githubAccessToken}`,
      },
    });
    const verifiedEmails = emails.data.filter(
      ({ email, verified }) =>
        verified === true && typeof email === "string" && email.trim(),
    );
    const verifiedEmail =
      verifiedEmails.find(({ primary }) => primary) ?? verifiedEmails[0];

    if (!verifiedEmail) {
      throw new ApiError(
        400,
        "Verify an email address on GitHub before signing up",
        { code: ErrorCodes.OAUTH_VERIFIED_EMAIL_REQUIRED },
      );
    }

    const email = verifiedEmail.email.trim().toLowerCase();
    if (await db.user.findUnique({ where: { email } })) {
      throw new ApiError(
        409,
        "An account already exists for this email. Sign in using your existing method.",
        { code: ErrorCodes.OAUTH_ACCOUNT_EXISTS },
      );
    }

    let username = login.trim().toLowerCase();
    if (await db.user.findUnique({ where: { username } })) {
      username = `${username}-${crypto.randomUUID().slice(0, 5)}`;
    }

    account = { id: crypto.randomUUID(), email, username };
  }

  const accessToken = generateAccessToken(account);
  const refreshToken = generateRefreshToken(account);
  const user = existingUser
    ? await db.user.update({
        where: { id: account.id },
        data: { refreshToken },
      })
    : await db.user.create({
        data: {
          ...account,
          githubId,
          isEmailVerified: true,
          fullname: name || login,
          avatarUrl: avatar_url || `https://github.com/identicons/${login}.png`,
          refreshToken,
        },
      });

  res.cookie("accessToken", accessToken, {
    httpOnly: true,
    secure: env.NODE_ENV === "production",
    maxAge: 3600000,
  });

  res.cookie("refreshToken", refreshToken, {
    httpOnly: true,
    secure: env.NODE_ENV === "production",
    maxAge: 3600000,
  });

  return res
    .status(201)
    .json(
      new ApiResponse(201, toPublicUserJSON(user), "GitHub Login successful"),
    );
});

export {
  registerUser,
  loginUser,
  logoutUser,
  verifyEmail,
  resendVerificationEmail,
  refreshAccessToken,
  forgotPasswordRequest,
  changeCurrentPassword,
  getCurrentUser,
  updateAccountDetails,
  updateUserAvatar,
  googleLogin,
  googleCallback,
  completeGoogleSignup,
  githubLogin,
  githubCallback,
};
