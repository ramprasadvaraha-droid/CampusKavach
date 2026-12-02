# CampusKavach local backend

A Node.js backend for the standalone CampusKavach pages. It serves the HTML and exposes same-origin APIs for owner sign-in, institution staff sign-in, institution provisioning, and parent verification. Runtime dependencies are listed in `package.json`.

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

Vercel serves the HTML files as static assets and routes `/api/*` to Node.js 22 serverless functions. Neon Postgres is selected automatically when `DATABASE_URL` is present. The production schema is initialized on startup. Vercel Cron invokes `/api/cron` daily; the endpoint requires `CRON_SECRET` and processes attendance and fee reminders. The daily schedule is compatible with Vercel Hobby. Reminders are still rate-limited to 48 hours apart, but due-date sends can be delayed by up to about one day; use Vercel Pro for more frequent scheduling.

Create a Neon project and a Vercel project connected to this repository. Add these environment variables to the Vercel project for Production (and Preview if needed):

- `DATABASE_URL`: Neon pooled connection string, including SSL mode.
- `RECORD_FINGERPRINT_KEY`: stable base64 encoding of 32 random bytes. Generate locally with `node -e "console.log(require('node:crypto').randomBytes(32).toString('base64'))"`; never rotate it after guardian records have been created.
- `CRON_SECRET`: a long random secret; Vercel sends it as the bearer token to the configured Cron endpoint.
- `APP_BASE_URL`: public HTTPS site origin, for example `https://your-project.vercel.app`.
- `SCHOOL_TIME_ZONE`: optional IANA timezone for timetable/attendance calculations; defaults to `Asia/Kolkata`.
- `SMTP_HOST`, `SMTP_PORT`, `SMTP_SECURE`, `SMTP_USER`, `SMTP_PASSWORD`, and `SMTP_FROM`: SMTP configuration for institution password-reset emails. Port defaults to 587; use `SMTP_SECURE=true` for implicit TLS (typically port 465). `SMTP_USER` and `SMTP_PASSWORD` must be set together.
- `ESSL_WEBHOOK_TOKEN`: only if ESSL events will be sent to the deployment.
- `BLE_GATEWAY_TOKEN`: only if BLE gateway events will be sent to the deployment.
- `WHATSAPP_ACCESS_TOKEN`, `WHATSAPP_PHONE_NUMBER_ID`, `WHATSAPP_FEE_TEMPLATE_NAME`, and `WHATSAPP_FEE_TEMPLATE_LANGUAGE`: only when approved WhatsApp fee reminders are ready.

Then deploy from Vercel. The owner creates each institution login by setting its email username and initial password. Configure SMTP if institutions need emailed password-reset links. After the first deployment, run `npm run bootstrap:owner -- owner@example.com` locally with the Vercel `DATABASE_URL` and an `OWNER_PASSWORD` set in that shell to create the first production owner. Do not commit connection strings, passwords, or SMTP credentials. Check `/api/health`, create the owner, sign in, and verify the Payments page before entering real records.

This deployment starts with the Neon schema; it does not copy the local SQLite database. Do not export student/guardian records until the institution explicitly approves the transfer and the Neon database access is restricted appropriately. Existing Vercel storage is not a substitute for database backups.

The bootstrap command prompts for a password without displaying it. Passwords must be 8 to 128 characters and include an uppercase letter, a number, and a special character. It creates only the first owner account; no credentials are seeded or committed.

Open `http://127.0.0.1:3000`. Use the portal chooser to reach each sign-in page. The backend creates `data/campuskavach.sqlite` and a private `data/record-fingerprint.key` on first use. Both are excluded from Git. Keep the fingerprint key backed up securely with the database; parent verification records cannot be matched if that key is lost.

Set `PORT` or `HOST` in the environment to change the local listener. The default host is `127.0.0.1` so the development server is not exposed to the local network.

## API overview

- `GET /api/health` checks server availability.
- `POST /api/auth/owner/login` and `POST /api/auth/institution/login` accept `{ "email", "password" }`.
- `GET /api/auth/me` returns the current session role and, for institution accounts, its enabled features.
- `POST /api/auth/logout` revokes the current session.
- `POST /api/owner/institutions/register` creates an institution and admin account with owner-provided credentials; owner session required. Body: `{ "name", "type", "email", "password", "features" }`. `features` contains boolean values for `hostelManagement`, `schoolOperations`, `feeManagement`, `parentPortal`, and `locationMonitoring`. The email address is the username; the password is stored as a hash.
- `POST /api/owner/institutions/:id/resend-link` emails a one-time password reset link; owner session and SMTP configuration required.
- `POST /api/institution/request-reset` sends a one-time password reset link if an institution account exists; returns a generic response either way.
- `DELETE /api/owner/institutions/:id` permanently deletes an institution and its dependent staff, students, admissions, attendance, permission requests, and layout; owner session required.
- `POST /api/owner/institutions/:id/staff` provisions institution staff; owner session required. Body: `{ "email", "password" }`.
- `POST /api/institution/parent-records` adds a parent verification record; institution session required. Body: `{ "studentName", "studentId", "parentMobile" }`.
- `DELETE /api/institution/parent-records` removes a verification record using the same body fields.
- `GET /api/institution/students` lists the signed-in institution's active roster; use `classId` and `sectionId` to filter by class and section, `unassigned=true` for students without a section, and `includeArchived=true` to include archived records. Institution session required.
- `POST /api/institution/students` registers a student with `{ "joiningDate", "monthlyFee", "reminder", "classId", "sectionId", ... }`; the Students page requires a class and section. Monthly fees are due on the same date each following month. Student IDs are scoped to the institution.
- Admissions are included in the owner-controlled `schoolOperations` feature. Share the institution-specific link from the Admissions page at `/apply.html?institutionId=<institution-id>` for family intake, or record walk-in/paper applications in the staff page. `GET /api/public/admissions/:institutionId` returns public institution information; `POST` accepts `{ "studentName", "dateOfBirth", "requestedClass", "academicYear", "previousSchool", "guardianName", "guardianMobile", "guardianEmail", "applicationNote" }` and returns a follow-up reference. Public submissions are rate limited and do not expose application records.
- `GET /api/institution/admissions` lists applications for the signed-in institution. `POST` records a staff-entered application using the same fields. `PATCH /api/institution/admissions/:id` records a review note and a valid decision transition: submitted → in review → offered → accepted → enrolled, with waitlisted, declined, or withdrawn outcomes. Staff share decisions with families directly; messages and document uploads are not part of this workflow.
- `POST /api/institution/admissions/:id/enroll` converts an accepted application into a student record and class/section enrollment in one transaction. Supply `{ "studentId", "classId", "sectionId", "joiningDate", "monthlyFee" }`; the class and section must belong to the institution. A student ID can only be enrolled once.
- The institution dashboard includes a setup checklist based on enabled modules and current records. The Students page can download a CSV template and preview up to 200 rows before importing; choose the target class and section first. Duplicate IDs and invalid rows are blocked, and each server-side result is shown separately. CSV import does not assign hostel rooms or grant fee-reminder consent.
- `DELETE /api/institution/students/:id` archives a student instead of erasing the record; associated attendance, fee, leave, parent, and enrollment history is retained. `POST /api/institution/students/:id/restore` returns the student to active operations with a new enrollment-history interval.
- `GET /api/institution/classes`, `POST /api/institution/classes`, and `PATCH`/`DELETE /api/institution/classes/:id` manage classes. Sections use `POST /api/institution/classes/:classId/sections` and `PATCH`/`DELETE /api/institution/classes/:classId/sections/:sectionId`. `PATCH` renames an item. Deletes are blocked while students or preserved enrollment history reference it; removing an unused class or section also removes its attached timetable periods.
- `GET`/`POST /api/institution/zones` and `PATCH`/`DELETE /api/institution/zones/:id` manage gate, classroom, ground, library, bus, and other zones. Classroom zones are created in Classes & Attendance and can be linked to timetable periods; a zone with attendance history or timetable links cannot be deleted.
- `GET`/`POST /api/institution/timetable` and `PATCH`/`DELETE /api/institution/timetable/:id` manage weekly timetable periods. Body: `{ "sectionId", "subject", "teacherName", "zoneId", "dayOfWeek", "startsAt", "endsAt" }`; weekday uses Sunday `0` through Saturday `6`, and times use `HH:mm` in `SCHOOL_TIME_ZONE` (default `Asia/Kolkata`). Updates retain overlap validation.
- `GET /api/institution/class-attendance?date=YYYY-MM-DD` calculates the roster from historical class/section enrollment intervals, zone events, and approved leave. Missing reader evidence is reported as `unverified`; gate presence without classroom presence is `missed_class`.
- `GET /api/institution/leave-requests` and `PATCH /api/institution/leave-requests/:id` let institution staff review school leave.
- `GET /api/institution/payments` lists generated fee cycles, parent updates, class-wise paid/unpaid summaries, and WhatsApp configuration status; institution session required. Select a class/section in the Payments page to load active students and their current-month fee state. `GET /api/institution/payments/students?classId=<id>&sectionId=<id>` returns current-month due details scoped to that institution, distinguishing unpaid, paid, not-yet-due, and no-fee records.
- `POST /api/institution/payments/:cycleId/mark-paid` marks a fee cycle paid and stops further reminders for that cycle; institution session required.
- `GET /api/institution/rooms/available` lists configured hostel rooms with unused capacity; room assignments are checked again when a student is registered or reassigned.
- `GET /api/institution/rooms` returns the read-only floor and room dashboard with capacities, occupied beds, available beds, and assigned students.
- `GET /api/parent/children` returns the verified guardian's linked children and their latest attendance status; parent session required.
- `GET /api/parent/attendance-alerts` returns 4-hour late-return alerts for the verified guardian's linked children; parent session required.
- `GET /api/parent/locations` returns the latest reported school zone only for children whose guardian enabled sharing; GPS coordinates are not collected by this endpoint.
- `POST /api/parent/location-consent` sets `{ "studentId", "granted" }` for a linked child. Sharing is off by default and can be withdrawn.
- `GET /api/parent/fees` lists pending fee cycles for linked children; `POST /api/parent/fee-responses` records `{ "studentId", "feeCycleId", "remark", "expectedPaymentDate" }` for the institution. A promise is not a payment.
- `GET /api/parent/leave-requests` and `POST /api/parent/leave-requests` list and submit school leave. Body: `{ "studentId", "leaveType", "startsAt", "endsAt", "reason", "pickupPerson", "pickupPhone" }`.
- `POST /api/parent/permission-requests` submits an outing permission request for a linked child. Body: `{ "studentId", "requestedFrom", "requestedUntil", "reason" }`.
- `GET /api/parent/permission-requests` lists the guardian's request history.
- `GET /api/institution/permission-requests` and `PATCH /api/institution/permission-requests/:id` let institution staff review, approve, or decline parent requests.
- `POST /api/integrations/essl/events` accepts `{ "institutionId", "studentId", "eventId", "event": "IN" | "OUT", "occurredAt" }` with `Authorization: Bearer <ESSL_WEBHOOK_TOKEN>`. Set `ESSL_WEBHOOK_TOKEN` before connecting an eSSL system.
- `POST /api/integrations/ble/events` accepts `{ "institutionId", "tagId", "eventId", "event": "IN" | "OUT", "occurredAt" }` with `Authorization: Bearer <BLE_GATEWAY_TOKEN>`. The tag ID must be assigned to that student in the institution workspace. A compatible BLE gateway must detect gate entry/exit and send these events; CampusKavach does not scan BLE devices itself. Event IDs are idempotent.
- `POST /api/integrations/ble/zones` accepts `{ "institutionId", "tagId", "eventId", "zoneId", "event": "ENTER" | "EXIT", "occurredAt" }` with `Authorization: Bearer <BLE_GATEWAY_TOKEN>`. Events are deduplicated and require a registered tag, active zone, and configured gateway. CampusKavach does not scan BLE devices itself.
- `GET /api/institution/attendance/alerts` lists persisted alerts for the signed-in institution. Warden alerts are created after a student has been outside for 2 hours; a parent alert is queued after 4 hours.
- `POST /api/parent/verify` matches those three fields and starts a parent session on success.

The backend checks attendance and fee reminders every 30 seconds while it is running. Warden alerts appear in the institution Students page after 2 hours; parent alerts appear in the verified Family Dashboard after 4 hours. eSSL and legacy BLE gate events update the gate attendance state, and duplicate event IDs are ignored. Zone-aware attendance requires compatible readers to send `ENTER` and `EXIT` events to the zone endpoint. Register each student's BLE tag ID and configure the reader/gateway separately; CampusKavach does not scan BLE devices itself. Use a stable tag identifier supported by your selected hardware rather than a randomized device MAC address. The classes, sections, timetable, leave workflow, fee remarks, and zone APIs are ready for a pilot, but accurate attendance requires tested reader placement and a vendor-specific gateway adapter. Parent location sharing is opt-in and reports only the last zone event. Bus GPS, speeding alerts, arrival ETAs, AI voice calls, WhatsApp inbound response processing, and automated payment classification are not implemented yet and need selected providers and further product decisions. Fee cycles are created only when their joining-date anniversary arrives, avoiding both early upcoming dues and back-billing existing students. Archived students receive no new fee cycles or reminders; their existing dues remain available in Payments and can still be settled. Staff record collections from the Payments page; online payment collection is not implemented. For opted-in guardians with a phone number, an unpaid fee is sent to WhatsApp on its due date and then every 48 hours until marked paid when the WhatsApp service is configured.

Institution registration uses credentials entered by the owner; passwords are stored as hashes and are never returned by the API. Password reset links are sent by email using the configured SMTP server, expire after 24 hours, and are never returned by the API. The unauthenticated reset request always returns the same generic response to avoid exposing whether an account exists; delivery failures are logged on the backend. Share initial passwords with institutions through a secure channel, not email.

During onboarding, the owner selects which features each institution can access. Hostel management is optional, including for schools. Disabled features are hidden in the institution and parent workspaces, rejected by their APIs, and skipped by the related fee and location background jobs. Existing institutions and direct registrations that omit `features` retain all features for backward compatibility.

Configure these SMTP variables on the server:

```powershell
$env:SMTP_HOST = "<SMTP host>"
$env:SMTP_PORT = "587"
$env:SMTP_SECURE = "false"
$env:SMTP_USER = "<SMTP username>"
$env:SMTP_PASSWORD = "<SMTP password>"
$env:SMTP_FROM = "CampusKavach <no-reply@example.com>"
npm start
```

For port 465, set `SMTP_SECURE` to `true`. Keep the credentials in the deployment secret store or a local, untracked environment file. Do not expose SMTP secrets in browser code.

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

The owner and institution provisioning APIs can be called by an authenticated same-origin client using `fetch`, JSON bodies, and the browser's session cookie. SMTP is not required to provision an institution; the owner sets its username and initial password. SMTP is required only for emailed password-reset links.

## Security notes

- Passwords are stored as salted scrypt hashes, never plaintext.
- Sessions use random opaque tokens; only token hashes are stored. Cookies are `HttpOnly`, `SameSite=Strict`, and use `Secure` when `NODE_ENV=production`.
- Login and parent-verification attempts are rate-limited. Cross-origin JSON writes are rejected.
- Parent verification compares a keyed HMAC fingerprint of normalized student name, student ID, and registered mobile. Raw values are not written to SQLite, and mismatches receive a generic response.
- Parent access to school-zone updates is opt-in per child. Only zone names and timestamps are exposed; location reporting is not a substitute for emergency communications or verified physical supervision.
- Deploy behind HTTPS before using real accounts or student data. Back up the database and fingerprint key together, restrict filesystem access to `data/`, and do not expose the development server directly to the public internet.
- Online payment collection, audit logging, parent update APIs, and vendor-specific BLE gateway integration still need product-specific implementation. Password reset links require configured SMTP. BLE tag presence alone is not proof of identity; use gateway-side safeguards and review attendance corrections.

## Tests

```powershell
npm test
```
