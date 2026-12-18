# Audio Rise — Node.js / Render Starter

This is a Node.js migration of the archived Audio Rise PHP + MySQL starter. It uses Express, EJS, PostgreSQL, server-side sessions, bcrypt password hashing, CSRF protection, rate limiting, SMTP email, and optional Cloudflare R2 presigned uploads.

## Included
- Black/charcoal + acid-lime Audio Rise interface
- Registration and login
- Email verification link flow (SMTP optional; dev link appears in server logs)
- Artist dashboard
- Release metadata submission
- Admin release review (approve/reject/needs changes)
- Audit log foundation
- Health check at `/healthz`
- PostgreSQL schema and Render start command
- Optional R2 presign endpoint for audio/artwork uploads

## Deploy to Render
1. Create a private GitHub repository and upload the contents of this folder.
2. In Render choose **New + → PostgreSQL**. Create a free database if available to your account/region.
3. In the database's connection details copy the **Internal Database URL**.
4. Create **New + → Web Service**, connect the GitHub repository, select the root directory, and set:
   - Runtime: Node
   - Build command: `npm install`
   - Start command: `npm start`
5. Add environment variables from `.env.example`. Set `DATABASE_URL` to the Render PostgreSQL Internal URL and generate a long random `SESSION_SECRET`.
6. The app applies `database/schema.sql` and creates its session table on startup.
7. Set `APP_URL` to the Render URL first. After deploy, add `audiorise.fun` (or a subdomain) in Render Custom Domains and follow the DNS records Render displays in Hostinger.
8. Once DNS is verified, update `APP_URL` to `https://audiorise.fun`.

## Environment variables
Required: `DATABASE_URL`, `SESSION_SECRET`.
Optional: SMTP values, initial admin values, and Cloudflare R2 values. Never commit `.env` or place secrets in frontend code.

## Important limitations before production
- The original archive is a small PHP/MySQL starter, not a complete commercial distributor. This Node package migrates its starter workflow; it does not implement every feature in the broader product specification.
- Release metadata submission and admin review work. Audio/artwork storage is not enabled until R2 credentials are configured. Render's local filesystem is ephemeral; do not store masters or cover art on the service disk.
- The R2 presign endpoint creates signed upload URLs, but the client-side uploader and object-key persistence need to be completed before enabling real uploads.
- DSP delivery, Content ID, royalty imports, payouts, subscriptions and payment processing are not connected. Never represent mock states as real delivery or earnings.
- Free hosting has resource, sleep, database-retention and usage limits. Confirm current limits in Render before production use.

## Local development
```bash
cp .env.example .env
npm install
# create a PostgreSQL database and apply database/schema.sql
npm start
```
