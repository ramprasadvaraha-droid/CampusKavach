# CampusKavach local backend

A dependency-free Node.js backend for the standalone CampusKavach pages. It serves the HTML and exposes same-origin APIs for owner sign-in, institution staff sign-in, institution provisioning, and parent verification.

## Requirements

- Node.js 22.5 or newer (`node:sqlite` is built in)
- PowerShell or another terminal

## Run locally

From this folder:

```powershell
npm run bootstrap:owner -- owner@example.com
npm start
```

## Deploy to Vercel and Neon

Vercel serves the HTML files as static assets and routes `/api/*` to Node.js 22 serverless functions. Neon Postgres is selected automatically when `DATABASE_URL` is present. The production schema is initialized on startup. Vercel Cron invokes `/api/cron` daily; the endpoint requires `CRON_SECRET` and processes attendance and rent reminders. The daily schedule is compatible with Vercel Hobby. Reminders are still rate-limited to 48 hours apart, but due-date sends can be delayed by up to about one day; use Vercel Pro for more frequent scheduling.

Create a Neon project and a Vercel project connected to this repository. Add these environment variables to the Vercel project for Production (and Preview if needed):

- `DATABASE_URL`: Neon pooled connection string, including SSL mode.
- `RECORD_FINGERPRINT_KEY`: stable base64 encoding of 32 random bytes. Generate locally with `node -e "console.log(require('node:crypto').randomBytes(32).toString('base64'))"`; never rotate it after guardian records have been created.
- `CRON_SECRET`: a long random secret; Vercel sends it as the bearer token to the configured Cron endpoint.
- `APP_BASE_URL`: public HTTPS site origin, for example `https://your-project.vercel.app`.
- `ESSL_WEBHOOK_TOKEN`: only if ESSL events will be sent to the deployment.
- `WHATSAPP_ACCESS_TOKEN`, `WHATSAPP_PHONE_NUMBER_ID`, `WHATSAPP_FEE_TEMPLATE_NAME`, and `WHATSAPP_FEE_TEMPLATE_LANGUAGE`: only when approved WhatsApp fee reminders are ready.

Then deploy from Vercel. After the first deployment, run `npm run bootstrap:owner -- owner@example.com` locally with the Vercel `DATABASE_URL` and an `OWNER_PASSWORD` set in that shell to create the first production owner. Do not commit the connection string or password. Check `/api/health`, create the owner, sign in, and verify the Payments page before entering real records.

This deployment starts with the Neon schema; it does not copy the local SQLite database. Do not export student/guardian records until the institution explicitly approves the transfer and the Neon database access is restricted appropriately. Existing Vercel storage is not a substitute for database backups.

The bootstrap command prompts for a password without displaying it. Passwords must be 8 to 128 characters and include an uppercase letter, a number, and a special character. It creates only the first owner account; no credentials are seeded or committed.

Open `http://127.0.0.1:3000`. Use the portal chooser to reach each sign-in page. The backend creates `data/campuskavach.sqlite` and a private `data/record-fingerprint.key` on first use. Both are excluded from Git. Keep the fingerprint key backed up securely with the database; parent verification records cannot be matched if that key is lost.

Set `PORT` or `HOST` in the environment to change the local listener. The default host is `127.0.0.1` so the development server is not exposed to the local network.

## API overview

- `GET /api/health` checks server availability.
- `POST /api/auth/owner/login` and `POST /api/auth/institution/login` accept `{ "email", "password" }`.
- `GET /api/auth/me` returns the current session role.
- `POST /api/auth/logout` revokes the current session.
- `POST /api/owner/institutions` creates an institution; owner session required. Body: `{ "name" }`.
- `DELETE /api/owner/institutions/:id` permanently deletes an institution and its dependent staff, students, attendance, permission requests, and layout; owner session required.
- `POST /api/owner/institutions/:id/staff` provisions institution staff; owner session required. Body: `{ "email", "password" }`.
- `POST /api/institution/parent-records` adds a parent verification record; institution session required. Body: `{ "studentName", "studentId", "parentMobile" }`.
- `DELETE /api/institution/parent-records` removes a verification record using the same body fields.
- `GET /api/institution/students` lists the signed-in institution's roster; institution session required.
- `POST /api/institution/students` registers a student with `{ "joiningDate", "monthlyFee", "reminder", ... }`; rent is due on the same date each following month. Student IDs are scoped to the institution.
- `GET /api/institution/payments` lists generated rent cycles and WhatsApp configuration status; institution session required.
- `POST /api/institution/payments/:cycleId/mark-paid` marks a rent cycle paid and stops further reminders for that cycle; institution session required.
- `GET /api/institution/rooms/available` lists configured hostel rooms with unused capacity; room assignments are checked again when a student is registered or reassigned.
- `GET /api/institution/rooms` returns the read-only floor and room dashboard with capacities, occupied beds, available beds, and assigned students.
- `GET /api/parent/children` returns the verified guardian's linked children and their latest attendance status; parent session required.
- `GET /api/parent/attendance-alerts` returns 4-hour late-return alerts for the verified guardian's linked children; parent session required.
- `POST /api/parent/permission-requests` submits an outing permission request for a linked child. Body: `{ "studentId", "requestedFrom", "requestedUntil", "reason" }`.
- `GET /api/parent/permission-requests` lists the guardian's request history.
- `GET /api/institution/permission-requests` and `PATCH /api/institution/permission-requests/:id` let institution staff review, approve, or decline parent requests.
- `POST /api/integrations/essl/events` accepts `{ "institutionId", "studentId", "eventId", "event": "IN" | "OUT", "occurredAt" }` with `Authorization: Bearer <ESSL_WEBHOOK_TOKEN>`. Set `ESSL_WEBHOOK_TOKEN` on the backend before connecting the ESSL server. Event IDs are idempotent.
- `GET /api/institution/attendance/alerts` lists persisted alerts for the signed-in institution. Warden alerts are created after a student has been outside for 2 hours; a parent alert is queued after 4 hours.
- `POST /api/parent/verify` matches those three fields and starts a parent session on success.

The backend checks attendance and rent reminders every 30 seconds while it is running. Warden alerts appear in the institution Students page after 2 hours; parent alerts appear in the verified Family Dashboard after 4 hours. Rent cycles are created only when their joining-date anniversary arrives, avoiding both early upcoming dues and back-billing existing students. Staff record collections from the Payments page. For opted-in guardians with a phone number, an unpaid cycle is sent to WhatsApp on its due date and then every 48 hours until marked paid.

WhatsApp fee reminders use Meta's Cloud API. Set these variables in the server's PowerShell session before starting or restarting the backend:

```powershell
$env:WHATSAPP_ACCESS_TOKEN = "<Meta access token>"
$env:WHATSAPP_PHONE_NUMBER_ID = "<WhatsApp Phone Number ID>"
$env:WHATSAPP_FEE_TEMPLATE_NAME = "<approved template name>"
$env:WHATSAPP_FEE_TEMPLATE_LANGUAGE = "en_IN"
$env:WHATSAPP_GRAPH_API_VERSION = "v23.0"
npm start
```

Use a supported Graph API version and keep credentials out of source control. The approved template must have four body parameters in this order: guardian name, student name, due date, and amount. Guardians must explicitly opt in on registration. A temporary Meta token is suitable only while it remains valid; production needs a durable system-user token. The server must stay running for scheduled reminders to be sent.

The owner and institution provisioning APIs can be called by an authenticated same-origin client using `fetch`, JSON bodies, and the browser's session cookie. The matching administration screens are not included yet.

## Security notes

- Passwords are stored as salted scrypt hashes, never plaintext.
- Sessions use random opaque tokens; only token hashes are stored. Cookies are `HttpOnly`, `SameSite=Strict`, and use `Secure` when `NODE_ENV=production`.
- Login and parent-verification attempts are rate-limited. Cross-origin JSON writes are rejected.
- Parent verification compares a keyed HMAC fingerprint of normalized student name, student ID, and registered mobile. Raw values are not written to SQLite, and mismatches receive a generic response.
- Deploy behind HTTPS before using real accounts or student data. Back up the database and fingerprint key together, restrict filesystem access to `data/`, and do not expose the development server directly to the public internet.
- Password reset, account recovery, audit logging, institution dashboard data APIs, and parent update APIs still need product-specific implementation.

## Tests

```powershell
npm test
```
