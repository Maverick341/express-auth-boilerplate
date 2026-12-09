# Express Auth Boilerplate

A modular authentication boilerplate built with Express.js. Includes JWT-based authentication, Google and GitHub OAuth (custom implementation), avatar uploads with Cloudinary, route protection, and Swagger API documentation.

---

### Features
- JWT-based authentication (login & register)
- Social login with Google and GitHub (custom OAuth flow)
- Avatar upload with Multer and Cloudinary
- Input validation with express-validator
- Protected routes with middleware
- Email testing using Mailtrap + Nodemailer
- Swagger UI integration for API docs at /api-docs
- Modular folder structure for scalability

---

### Tech Stack
- Node.js + Express.js
- PostgreSQL + Prisma ORM
- JWT, bcrypt
- Multer, Cloudinary
- Nodemailer, Mailtrap
- Custom OAuth (Google & GitHub)
- Swagger (OpenAPI 3.0)

---

### Folder Structure

```
project-root/
├── prisma/
├── public/
├── src/
│   ├── config/
│   ├── controllers/
│   ├── db/
│   ├── middlewares/
│   ├── routes/
│   ├── utils/
│   ├── app.js
│   └── index.js
├── .env
├── .env.sample
├── .gitignore
├── package.json
├── README.md
```

---

### Getting Started

Use Node.js 20.19+, 22.12+, or 24+ and a running PostgreSQL instance with an empty database.

```bash
npm ci
cp .env.sample .env
```

Set `DATABASE_URL` in `.env` to your PostgreSQL connection URL. Fill in the auth, mail, and Cloudinary settings, and point `BASE_URL` at the API so verification and reset links use the correct host.

```bash
npm run db:generate
npm run db:deploy
npm run dev
```

`npm run db:migrate -- --name <change>` creates a development migration after a schema change. Run `npm run db:deploy` in the deployment environment before starting the app.

The initial migration creates the PostgreSQL tables. Existing MongoDB users require a separate data import. Preserve their string IDs and bcrypt password hashes, flatten the avatar fields, map roles to `ADMIN` or `USER`, and assign unique usernames to any accounts missing one.

---
### API Endpoints

| Method | Route                             | Description                              |
|--------|-----------------------------------|------------------------------------------|
| POST   | `/register`                       | Register a new user                      |
| POST   | `/login`                          | Login user                               |
| GET    | `/verifyEmail/:token`            | Verify email using token                 |
| POST   | `/resendVerifyEmail`             | Resend verification email                |
| GET    | `/refreshAccessToken`            | Refresh access token using cookie        |
| GET    | `/profile`                        | Get current logged-in user's profile     |
| GET    | `/logout`                         | Log out current user                     |
| POST   | `/forgotPassword`                | Request password reset email             |
| POST   | `/resetPassword/:token`          | Reset password using token               |
| POST   | `/updateProfile`                 | Update user profile                      |
| PATCH  | `/updateAvatar`                  | Update or upload avatar image            |
| GET    | `/google`                         | Initiate Google OAuth login              |
| GET    | `/google/callback`               | Google OAuth callback                    |
| POST   | `/set-google-oauth-username`     | Set username after Google OAuth login    |
| GET    | `/github`                         | Initiate GitHub OAuth login              |
| GET    | `/github/callback`               | GitHub OAuth callback                    |


---
### API Documentation
- Swagger UI available at: `http://localhost:${PORT}/api/v1/api-docs`

---

### License
Licensed under the MIT License.
