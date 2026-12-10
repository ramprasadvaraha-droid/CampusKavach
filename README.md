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

Vercel serves the HTML files as static assets and routes `/api/*` to Node.js 22 serverless functions in the Mumbai region (`bom1`). Neon Postgres is selected automatically when `DATABASE_URL` is present. The production schema is initialized on startup. Vercel Cron invokes `/api/cron` daily; the endpoint requires `CRON_SECRET`, processes attendance and fee reminders, and deletes raw BLE zone events older than 90 days. The daily schedule is compatible with Vercel Hobby. Reminders are still rate-limited to 48 hours apart, but due-date sends can be delayed by up to about one day; use Vercel Pro for more frequent scheduling. Provision Neon in an India region as well; the Vercel setting does not move or select the database region.

Create a Neon project and a Vercel project connected to this repository. Add these environment variables to the Vercel project for Production (and Preview if needed):

- `DATABASE_URL`: Neon pooled connection string, including SSL mode.
- `RECORD_FINGERPRINT_KEY`: stable base64 encoding of 32 random bytes. Generate locally with `node -e "console.log(require('node:crypto').randomBytes(32).toString('base64'))"`; never rotate it after guardian records have been created.
- `CRON_SECRET`: a long random secret; Vercel sends it as the bearer token to the configured Cron endpoint.
- `APP_BASE_URL`: public HTTPS site origin, for example `https://your-project.vercel.app`.
- `SCHOOL_TIME_ZONE`: optional IANA timezone for timetable/attendance calculations; defaults to `Asia/Kolkata`.
- `SMTP_HOST`, `SMTP_PORT`, `SMTP_SECURE`, `SMTP_USER`, `SMTP_PASSWORD`, and `SMTP_FROM`: SMTP configuration for institution password-reset emails. Port defaults to 587; use `SMTP_SECURE=true` for implicit TLS (typically port 465). `SMTP_USER` and `SMTP_PASSWORD` must be set together.
- `ESSL_WEBHOOK_TOKEN`: only if ESSL events will be sent to the deployment.
- `BLE_GATEWAY_TOKEN`: only if BLE gateway events will be sent to the deployment.
- `BUS_GPS_WEBHOOK_TOKEN`: only if bus GPS locations will be sent to the deployment.
- `WHATSAPP_ACCESS_TOKEN`, `WHATSAPP_PHONE_NUMBER_ID`, `WHATSAPP_FEE_TEMPLATE_NAME`, and `WHATSAPP_FEE_TEMPLATE_LANGUAGE`: only when approved WhatsApp fee reminders are ready.

Run `npm run check:production` in a secure environment with the deployment variables injected before release. It checks required variable presence/format, validates the optional bus GPS token when set, and checks Mumbai Vercel region, daily cron configuration, and the 90-day BLE-event retention setting; it does not connect to Neon and never prints secret values.

The following are release gates and need real provider/school verification; a passing code check does not mean they are complete:

- Confirm the Neon project is physically hosted in India. Configure its backup/PITR retention to the school-approved policy and complete a restore drill into an isolated environment, including verifying how restored backups treat deleted location data.
- Pilot the actual BLE gateways and student tags in classrooms. Verify enter/exit accuracy, reader heartbeats and offline behavior, and teacher alerts against the school's real timetable and roster.
- Obtain school approval for parent consent, location and backup retention, and emergency escalation/response procedures before enabling those workflows.
- Have a teacher, institution admin, and parent test attendance submission, admin sign-off, parent access, and correction/reopening flows using a dedicated pilot institution.

The institution dashboard includes a school-side pilot evidence tracker for policy approval, the BLE pilot, and role-based UAT. Each update requires a note and is audited by staff account; it is a school attestation only and cannot verify provider settings or real-world results.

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
- `POST /api/owner/request-reset` sends a one-time owner password reset link if the owner account exists; returns a generic response either way.
- `POST /api/auth/owner/reset` consumes an owner reset link, updates the password, and revokes existing owner sessions.
- `DELETE /api/owner/institutions/:id` permanently deletes an institution and its dependent staff, students, admissions, attendance, permission requests, and layout; owner session required.
- `POST /api/owner/institutions/:id/staff` provisions institution staff; owner session required. Body: `{ "email", "password" }`.
- `POST /api/institution/parent-records` adds a parent verification record; institution session required. Body: `{ "studentName", "studentId", "parentMobile" }`.
- `DELETE /api/institution/parent-records` removes a verification record using the same body fields.
- `GET /api/institution/students` lists the signed-in institution's active roster; use `classId` and `sectionId` to filter by class and section, `unassigned=true` for students without a class, and `includeArchived=true` to include archived records. Institution session required.
- `POST /api/institution/students` registers a student with `{ "joiningDate", "monthlyFee", "reminder", "classId", "sectionId", ... }`; choose both a class and one of its active sections in the Students page. Monthly fees are due on the same date each following month. Student IDs are scoped to the institution.
- Admissions are included in the owner-controlled `schoolOperations` feature. Share the institution-specific link from the Admissions page at `/apply.html?institutionId=<institution-id>` for family intake, or record walk-in/paper applications in the staff page. `GET /api/public/admissions/:institutionId` returns public institution information; `POST` accepts `{ "studentName", "dateOfBirth", "requestedClass", "academicYear", "previousSchool", "guardianName", "guardianMobile", "guardianEmail", "applicationNote" }` and returns a follow-up reference. Public submissions are rate limited and do not expose application records.
- `GET /api/institution/admissions` lists applications for the signed-in institution. `POST` records a staff-entered application using the same fields. `PATCH /api/institution/admissions/:id` records a review note and a valid decision transition: submitted → in review → offered → accepted → enrolled, with waitlisted, declined, or withdrawn outcomes. Staff share decisions with families directly; messages and document uploads are not part of this workflow.
- `POST /api/institution/admissions/:id/enroll` converts an accepted application into a student record and class enrollment in one transaction. Supply `{ "studentId", "classId", "sectionId", "joiningDate", "monthlyFee" }`; `sectionId` must be an active section belonging to `classId`. A student ID can only be enrolled once.
- The institution dashboard includes a setup checklist based on enabled modules and current records. The Students page can download a CSV template and preview up to 200 rows before importing; choose the target class and section first. Duplicate IDs and invalid rows are blocked, and each server-side result is shown separately. CSV import does not assign hostel rooms or grant fee-reminder consent.
- `DELETE /api/institution/students/:id` archives a student instead of erasing the record; associated attendance, fee, leave, parent, and enrollment history is retained. `POST /api/institution/students/:id/restore` returns the student to active operations with a new enrollment-history interval.
- `GET /api/institution/classes`, `POST /api/institution/classes`, and `PATCH`/`DELETE /api/institution/classes/:id` manage classes. `POST /api/institution/classes/:id/sections` adds a section; `PATCH` and `DELETE /api/institution/classes/:id/sections/:sectionId` rename or delete an empty section. Each class starts with a protected `General` section so existing rosters remain intact. Sections with students or preserved enrollment history cannot be deleted.
- `GET`/`POST /api/institution/zones` and `PATCH`/`DELETE /api/institution/zones/:id` manage gate, classroom, ground, library, bus, and other zones. The zones list includes each reader's latest heartbeat status. Classroom zones are created in Classes & Attendance and can be linked to timetable periods; a zone with attendance history or timetable links cannot be deleted.
- `GET`/`POST /api/institution/timetable` and `PATCH`/`DELETE /api/institution/timetable/:id` manage weekly timetable periods. Body: `{ "sectionId", "subject", "teacherName", "zoneId", "dayOfWeek", "startsAt", "endsAt" }`; weekday uses Sunday `0` through Saturday `6`, and times use `HH:mm` in `SCHOOL_TIME_ZONE` (default `Asia/Kolkata`). Updates retain overlap validation.
- `GET /api/institution/class-attendance?date=YYYY-MM-DD` calculates the roster from historical class/section enrollment intervals, zone events, and approved leave. Missing reader evidence is reported as `unverified`; gate presence without classroom presence is `missed_class`.
- `GET /api/teacher/sections/:sectionId/classroom-presence` gives an assigned class teacher the active period's reader-derived roster and persisted alerts for rostered students not detected after a five-minute grace period, unexpected students in the room, or a stale reader heartbeat. Teachers can acknowledge alerts with `POST /api/teacher/sections/:sectionId/classroom-alerts/:alertId/acknowledge`; alerts resolve automatically when the underlying condition clears. `GET /api/parent/classroom-presence` shows each linked child's current-period status only when the guardian has enabled existing school-zone sharing for that child. An offline or unconfigured reader makes attendance unverified rather than assuming presence or absence.
- `GET`/`PUT /api/teacher/sections/:sectionId/attendance` provides the class teacher's daily register. Verified BLE classroom entries prefill `autoStatus: "present"`; absent or unverified students are never automatically marked absent. The teacher reviews and saves the register, and each actual change is retained in the response's audit history. `POST /api/teacher/sections/:sectionId/attendance/submit` requires a saved status for every active student and submits the register to the principal/admin. The in-app sign-off queue is available at `GET /api/institution/attendance-registers?date=YYYY-MM-DD`. Institution staff review with `GET /api/institution/sections/:sectionId/attendance?date=YYYY-MM-DD` and lock using `POST /api/institution/sections/:sectionId/attendance/status` with `{ "date", "action": "lock" }`. Reopening a locked register uses `action: "reopen"` and requires a 5–500 character reason; submission, lock, and reopening are retained in an approval history. Teachers cannot edit submitted or locked registers.
- Raw BLE zone events are retained for 90 days in the live database and purged daily by the scheduled job (and daily while the local server is running). The signed-off teacher attendance register and its edit/approval audit history are stored separately and are not deleted by this purge. BLE-derived historical class reports may no longer be reproducible after their underlying events expire. Provider backups and point-in-time recovery may retain purged rows longer; configure Neon backup/PITR retention to match the school's approved policy and verify it with a restore drill.
- `GET /api/institution/leave-requests` and `PATCH /api/institution/leave-requests/:id` let institution staff review school leave.
- `GET /api/institution/payments` lists generated fee cycles, parent updates, class-wise paid/unpaid summaries, and WhatsApp configuration status; paid entries include the recorded amount, payment method, reference, received time, and staff account. Institution session required. Select a class/section in the Payments page to load active students and their current-month fee state. `GET /api/institution/payments/students?classId=<id>&sectionId=<id>` returns current-month due details scoped to that institution, distinguishing unpaid, paid, not-yet-due, and no-fee records.
- `POST /api/institution/payments/:cycleId/mark-paid` marks a fee cycle paid and atomically adds a manual payment-history record. Optional body: `{ "paymentMethod": "cash" | "upi" | "bank_transfer" | "cheque" | "other", "reference": "...", "note": "..." }`. Existing clients may omit the body; those entries are labeled as method not recorded. This does not process an online payment.
- `GET /api/institution/rooms/available` lists configured hostel rooms with unused capacity; room assignments are checked again when a student is registered or reassigned.
- `GET /api/institution/rooms` returns the read-only floor and room dashboard with capacities, occupied beds, available beds, and assigned students.
- `GET /api/parent/children` returns the verified guardian's linked children and their latest attendance status; parent session required.
- `GET /api/parent/attendance-alerts` returns 4-hour late-return alerts for the verified guardian's linked children; parent session required.
- `GET /api/parent/locations` returns the latest reported school zone only for children whose guardian enabled sharing; GPS coordinates are not collected by this endpoint.
- `POST /api/parent/location-consent` sets `{ "studentId", "granted" }` for a linked child. Sharing is off by default and can be withdrawn.
- `GET /api/parent/fees` lists pending fee cycles for linked children; `POST /api/parent/fee-responses` records `{ "studentId", "feeCycleId", "remark", "expectedPaymentDate" }` for the institution. A promise is not a payment.
- `GET /api/parent/fees/history` lists up to 200 school-recorded collections for the verified guardian's linked children. It does not expose staff-only notes or process payments.
- `GET /api/parent/leave-requests` and `POST /api/parent/leave-requests` list and submit school leave. Body: `{ "studentId", "leaveType", "startsAt", "endsAt", "reason", "pickupPerson", "pickupPhone" }`.
- `POST /api/parent/permission-requests` submits an outing permission request for a linked child. Body: `{ "studentId", "requestedFrom", "requestedUntil", "reason" }`.
- `GET /api/parent/permission-requests` lists the guardian's request history.
- `GET /api/institution/permission-requests` and `PATCH /api/institution/permission-requests/:id` let institution staff review, approve, or decline parent requests.
- `POST /api/integrations/essl/events` accepts `{ "institutionId", "studentId", "eventId", "event": "IN" | "OUT", "occurredAt" }` with `Authorization: Bearer <ESSL_WEBHOOK_TOKEN>`. Set `ESSL_WEBHOOK_TOKEN` before connecting an eSSL system.
- `POST /api/integrations/ble/events` accepts `{ "institutionId", "tagId", "eventId", "event": "IN" | "OUT", "occurredAt" }` with `Authorization: Bearer <BLE_GATEWAY_TOKEN>`. The tag ID must be assigned to that student in the institution workspace. A compatible BLE gateway must detect gate entry/exit and send these events; CampusKavach does not scan BLE devices itself. Event IDs are idempotent.
- `POST /api/integrations/ble/zones` accepts `{ "institutionId", "tagId", "eventId", "zoneId", "event": "ENTER" | "EXIT", "occurredAt" }` with `Authorization: Bearer <BLE_GATEWAY_TOKEN>`. Events are deduplicated and require a registered tag, active zone, and configured gateway. CampusKavach does not scan BLE devices itself.
- `POST /api/integrations/ble/heartbeat` accepts `{ "institutionId", "zoneId", "gatewayId" }` with the same bearer token. Send a heartbeat about once per minute for every zone reader. A reader is shown offline after five minutes without a heartbeat; before its first heartbeat, health is shown as unknown.
- `GET /api/institution/transport` lists tenant-scoped routes, buses, stops, current bus locations, and student assignments. Institution staff can `POST` routes, buses, and stops; `PUT /api/institution/transport/assignments` assigns one bus and stop to a student. `DELETE /api/institution/transport/assignments/:studentId` unassigns a student; routes, buses, or stops can be deleted only when dependent records are removed first.
- `POST /api/integrations/bus-gps/locations` accepts `{ "institutionId", "busId", "eventId", "latitude", "longitude", "occurredAt" }` with `Authorization: Bearer <BUS_GPS_WEBHOOK_TOKEN>`. Events must target a registered bus, use valid coordinates, and be newer than the bus's latest event. A compatible GPS device or vendor gateway must send the updates; CampusKavach does not provide or certify GPS hardware.
- `GET /api/parent/transport` returns assigned bus details only after the school-policy readiness gate is verified and the guardian has opted in for that child. `POST /api/parent/transport-consent` changes that separate, per-child opt-in; guardians can always turn sharing off. Bus coordinates older than five minutes are not exposed. The application stores only each bus's latest point (not a route history); scheduled stop times are school-day estimates, not traffic-aware ETAs.
- `GET /api/institution/notifications/status` exposes provider-neutral delivery status. In-app notices are available; SMS remains `provider_unconfigured`. Push is available only when Firebase is configured and the institution's school-policy approval gate is verified.
- `GET /api/institution/attendance/alerts` lists persisted alerts for the signed-in institution. Warden alerts are created after a student has been outside for 2 hours; a parent alert is queued after 4 hours.
- `POST /api/parent/verify` matches those three fields and starts a parent session on success.

The backend checks attendance and fee reminders every 30 seconds while it is running. Warden alerts appear in the institution Students page after 2 hours; parent alerts appear in the verified Family Dashboard after 4 hours. eSSL and legacy BLE gate events update the gate attendance state, and duplicate event IDs are ignored. Zone-aware attendance requires compatible readers to send `ENTER` and `EXIT` events to the zone endpoint and periodic heartbeats to the heartbeat endpoint. Register each student's BLE tag ID and configure the reader/gateway separately; CampusKavach does not scan BLE devices itself. Use a stable tag identifier supported by your selected hardware rather than a randomized device MAC address. Accurate attendance requires tested reader placement and a vendor-specific gateway adapter; the app does not supply or certify BLE hardware. Classroom attendance and parent classroom status are derived from BLE events; teacher alerts are persisted, acknowledged in-app, and resolve when their conditions clear. Parent school-zone sharing is opt-in and reports only the last zone event. Firebase push is optional and user-opt-in: attendance and announcement alerts go to linked guardians and relevant staff; fee reminders go to subscribed guardians every 48 hours after a due date; bus-location alerts are rate-limited to one per 30 minutes and require school-policy approval plus each guardian's transport consent. Push messages avoid student details on the lock screen. SMS remains unconfigured. Bus routes, stop schedules, student assignments, guardian opt-in, and latest-point GPS ingestion are implemented, but require GPS hardware and a secured feed. The bus display hides stale positions and shows scheduled stop times only; it does not calculate road-aware ETAs or speeding alerts. Emergency escalation is not enabled until each school approves and configures its response plan. AI voice calls, WhatsApp inbound response processing, and automated payment classification are not implemented. Fee cycles are created only when their joining-date anniversary arrives, avoiding both early upcoming dues and back-billing existing students. Archived students receive no new fee cycles or reminders; their existing dues remain available in Payments and can still be settled. Staff record manual collections in the Payments page; each paid fee now has a durable history record with method, reference, collection time, and recorder, and guardians can view linked-child payment history. Online payment collection is not implemented. For opted-in guardians with a phone number and reminder consent, an unpaid fee is sent to WhatsApp on its due date and then every 48 hours until marked paid when the WhatsApp service is configured.

Institution registration uses credentials entered by the owner; passwords are stored as hashes and are never returned by the API. Institution and owner password reset links are sent by email using the configured SMTP server, expire after 24 hours, and are never returned by the API. Unauthenticated reset requests return the same generic response to avoid exposing whether an account exists. Reset emails require SMTP configuration; missing configuration is reported, and delivery failures are logged without exposing account existence or SMTP credentials.

During onboarding, the owner selects which features each institution can access. Hostel management is optional, including for schools. Disabled features are hidden in the institution and parent workspaces, rejected by their APIs, and skipped by the related fee and location background jobs. Existing institutions and direct registrations that omit `features` retain all features for backward compatibility.

Configure these SMTP variables on the server for institution and owner password reset emails:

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

Firebase Cloud Messaging (FCM) push requires the Firebase Web App configuration, a Web Push VAPID public key, and a Firebase service account with permission to send FCM v1 messages. Configure these server environment variables; keep the service-account JSON in the deployment secret store and never expose it to browser code or source control:

```powershell
$env:FIREBASE_PUSH_ENABLED = "true"
$env:FIREBASE_PROJECT_ID = "<Firebase project ID>"
$env:FIREBASE_WEB_CONFIG = '{"apiKey":"...","authDomain":"...","projectId":"...","messagingSenderId":"...","appId":"..."}'
$env:FIREBASE_VAPID_KEY = "<Web Push public key>"
$env:FIREBASE_SERVICE_ACCOUNT_JSON = '<service-account JSON>'
npm start
```

Enable the Firebase Cloud Messaging API and only set `FIREBASE_PUSH_ENABLED=true` after the institution has approved its notification policy and verified its school-policy gate. Push tokens are encrypted at rest with the record key. Parents, teachers, and institution staff must opt in on each browser/device; guardians can opt out from the same dashboard. HTTPS is required outside localhost. Push delivery remains unavailable when any required Firebase setting is missing.

## Security notes

- Passwords are stored as salted scrypt hashes, never plaintext.
- Sessions use random opaque tokens; only token hashes are stored. Cookies are `HttpOnly`, `SameSite=Strict`, and use `Secure` when `NODE_ENV=production`.
- Login and parent-verification attempts are rate-limited. Cross-origin JSON writes are rejected.
- Parent verification compares a keyed HMAC fingerprint of normalized student name, student ID, and registered mobile. Raw values are not written to SQLite, and mismatches receive a generic response.
- Parent access to school-zone updates is opt-in per child. Only zone names and timestamps are exposed; location reporting is not a substitute for emergency communications or verified physical supervision.
- Teacher attendance corrections are retained with the teacher, previous/new status, note, and timestamp. Reader-derived evidence only pre-fills present; a teacher must review and save the official daily register.
- Deploy behind HTTPS before using real accounts or student data. Back up the database and fingerprint key together, restrict filesystem access to `data/`, and do not expose the development server directly to the public internet.
- Online payment collection, a general institution-wide audit log, parent update APIs, and vendor-specific BLE gateway integration still need product-specific implementation. Term-mark edits and finalization events are recorded in the term review history. Password reset links require configured SMTP. BLE tag presence alone is not proof of identity; use gateway-side safeguards and review attendance corrections.

## Tests

```powershell
npm test
```
