import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import { generateKeyPairSync, randomUUID } from "node:crypto";
import { createBackendServer, processAttendanceAlerts } from "../server.mjs";
import { addMonthsClamped, dateInTimeZone, parseMonthlyFeePaise, processFeeReminders, validateJoiningDate } from "../lib/billing.mjs";
import { toPostgresSql } from "../lib/neon-database.mjs";
import { createDatabase } from "../lib/database.mjs";
import { assertPassword, hashPassword } from "../lib/security.mjs";
import { isSmtpConfigured } from "../lib/email.mjs";
import { prepareStudentCsvImport } from "../lib/student-csv.mjs";
import { prepareTermMarksCsvImport } from "../lib/term-marks-csv.mjs";
import {
  createFirebasePushSender,
  decryptPushToken,
  encryptPushToken,
  fingerprintPushToken,
  getFirebasePushConfig
} from "../lib/push-notifications.mjs";

test("password policy accepts eight-character complex passwords and rejects weak ones", () => {
  assert.doesNotThrow(() => assertPassword("V8!qL3@x"));
  assert.throws(() => assertPassword("short1!"), /8 to 128 characters/);
  assert.throws(() => assertPassword("password1!"), /uppercase letter/);
  assert.throws(() => assertPassword("Password!"), /number/);
  assert.throws(() => assertPassword("Password1"), /special character/);
  assert.throws(() => assertPassword("V8qL3xx "), /special character/);
});

test("SMTP is not ready when authentication credentials are only partially configured", () => {
  const baseConfig = {
    SMTP_HOST: "smtp.gmail.com",
    SMTP_FROM: "CampusKavach <sender@example.com>",
    SMTP_USER: "sender@example.com"
  };
  assert.equal(isSmtpConfigured(baseConfig), false);
  assert.equal(isSmtpConfigured({ ...baseConfig, SMTP_PASSWORD: "app-password" }), true);
});

test("Firebase push tokens are encrypted and sender caches OAuth credentials", async () => {
  const recordKey = Buffer.alloc(32, 7);
  const encrypted = encryptPushToken("fictional-fcm-token", recordKey);
  assert.notEqual(encrypted, "fictional-fcm-token");
  assert.equal(decryptPushToken(encrypted, recordKey), "fictional-fcm-token");
  assert.throws(() => decryptPushToken(encrypted, Buffer.alloc(32, 8)));
  assert.equal(getFirebasePushConfig({}).configured, false);

  const { privateKey } = generateKeyPairSync("rsa", { modulusLength: 2048 });
  const requests = [];
  const environment = {
    FIREBASE_PUSH_ENABLED: "true",
    FIREBASE_PROJECT_ID: "campuskavach-test",
    FIREBASE_VAPID_KEY: "public-vapid-key",
    FIREBASE_WEB_CONFIG: JSON.stringify({
      apiKey: "public-api-key",
      projectId: "campuskavach-test",
      messagingSenderId: "123456789",
      appId: "1:123456789:web:abcdef"
    }),
    FIREBASE_SERVICE_ACCOUNT_JSON: JSON.stringify({
      project_id: "campuskavach-test",
      client_email: "firebase-admin@campuskavach-test.iam.gserviceaccount.com",
      private_key: privateKey.export({ type: "pkcs8", format: "pem" })
    })
  };
  assert.equal(getFirebasePushConfig(environment).configured, true);
  const sender = createFirebasePushSender({
    environment,
    fetcher: async (url, options) => {
      requests.push({ url, options });
      return url.includes("oauth2.googleapis.com")
        ? { ok: true, status: 200, json: async () => ({ access_token: "test-access-token", expires_in: 3600 }) }
        : { ok: true, status: 200, json: async () => ({ name: "projects/campuskavach-test/messages/1" }) };
    }
  });
  await sender({ token: "fictional-fcm-token", title: "Test", body: "Test message" });
  await sender({ token: "fictional-fcm-token", title: "Test 2", body: "Second message" });
  assert.equal(requests.length, 3);
  assert.match(requests[0].options.body.toString(), /jwt-bearer/);
  assert.equal(requests[1].options.headers.Authorization, "Bearer test-access-token");
  assert.equal(JSON.parse(requests[1].options.body).message.notification.body, "Test message");
});

test("push registration is authenticated, scoped, and removable", async (t) => {
  const database = createDatabase(":memory:");
  const institutionId = randomUUID();
  const staffId = randomUUID();
  database.prepare("INSERT INTO institutions (id, name, is_active) VALUES (?, ?, 1)")
    .run(institutionId, "Push Setup School");
  database.prepare("INSERT INTO users (id, email, password_hash, role, institution_id, email_verified) VALUES (?, ?, ?, 'institution', ?, 1)")
    .run(staffId, "push-staff@school.test", await hashPassword("StrongPass!2026"), institutionId);
  database.prepare(`
    INSERT INTO institution_pilot_readiness (institution_id, gate_key, status, updated_at)
    VALUES (?, 'school-policy', 'verified', ?)
  `).run(institutionId, Date.now());
  const pushEnvironment = {
    FIREBASE_PUSH_ENABLED: "true",
    FIREBASE_PROJECT_ID: "campuskavach-test",
    FIREBASE_VAPID_KEY: "public-vapid-key",
    FIREBASE_WEB_CONFIG: JSON.stringify({
      apiKey: "public-api-key",
      projectId: "campuskavach-test",
      messagingSenderId: "123456789",
      appId: "1:123456789:web:abcdef"
    }),
    FIREBASE_SERVICE_ACCOUNT_JSON: JSON.stringify({
      project_id: "campuskavach-test",
      client_email: "firebase-admin@campuskavach-test.iam.gserviceaccount.com",
      private_key: "test-key"
    })
  };
  const server = createBackendServer({
    database,
    recordKey: Buffer.alloc(32, 19),
    pushEnvironment,
    sendPushNotification: async () => ({}),
    runBackgroundJobs: false
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  t.after(async () => {
    await new Promise((resolve) => server.close(resolve));
    server.closeDatabase();
  });

  const baseUrl = `http://127.0.0.1:${server.address().port}`;
  const config = await (await fetch(`${baseUrl}/api/push/config`)).json();
  assert.equal(config.configured, true);
  assert.equal(config.vapidKey, "public-vapid-key");
  assert.equal("serviceAccount" in config, false);
  const login = await fetch(`${baseUrl}/api/auth/institution/login`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ email: "push-staff@school.test", password: "StrongPass!2026" })
  });
  assert.equal(login.status, 200);
  const cookie = login.headers.get("set-cookie").split(";")[0];
  const token = "fictional-push-token-value-1234567890";
  const register = await fetch(`${baseUrl}/api/push/register`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Cookie: cookie },
    body: JSON.stringify({ token })
  });
  assert.equal(register.status, 200);
  assert.deepEqual(await register.json(), { registered: true });
  const stored = database.prepare("SELECT token_ciphertext FROM push_tokens WHERE recipient_id = ?").get(staffId);
  assert.ok(stored.token_ciphertext);
  assert.equal(stored.token_ciphertext.includes(token), false);
  const unregister = await fetch(`${baseUrl}/api/push/unregister`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Cookie: cookie },
    body: JSON.stringify({ token })
  });
  assert.equal(unregister.status, 200);
  assert.deepEqual(await unregister.json(), { registered: false });
  assert.equal(database.prepare("SELECT COUNT(*) AS count FROM push_tokens").get().count, 0);
});

test("owner password reset emails a one-time link, revokes sessions, and reports delivery failure", async (t) => {
  const temporaryDirectory = mkdtempSync(path.join(tmpdir(), "campuskavach-owner-reset-"));
  const database = createDatabase(path.join(temporaryDirectory, "owner-reset.sqlite"));
  const ownerId = randomUUID();
  database.prepare("INSERT INTO users (id, email, password_hash, role, institution_id) VALUES (?, ?, ?, 'owner', NULL)")
    .run(ownerId, "owner@campuskavach.test", await hashPassword("OwnerPass!2026"));

  const setupEmails = [];
  let failEmailDelivery = false;
  const server = createBackendServer({
    database,
    recordKey: Buffer.alloc(32, 29),
    sendSetupEmail: async (message) => {
      if (failEmailDelivery) throw new Error("SMTP connection refused");
      setupEmails.push(message);
    }
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  t.after(async () => {
    await new Promise((resolve) => server.close(resolve));
    await server.closeDatabase();
    rmSync(temporaryDirectory, { recursive: true, force: true });
  });

  const baseUrl = `http://127.0.0.1:${server.address().port}`;
  const login = await fetch(`${baseUrl}/api/auth/owner/login`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ email: "owner@campuskavach.test", password: "OwnerPass!2026" })
  });
  assert.equal(login.status, 200);
  const ownerCookie = login.headers.get("set-cookie").split(";")[0];

  const requestReset = (email) => fetch(`${baseUrl}/api/owner/request-reset`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ email })
  });
  const resetResponse = await requestReset("owner@campuskavach.test");
  assert.equal(resetResponse.status, 200);
  assert.deepEqual(await resetResponse.json(), { resetRequested: true });
  assert.equal(setupEmails.length, 1);
  assert.equal(setupEmails[0].to, "owner@campuskavach.test");
  const setupUrl = new URL(setupEmails[0].setupUrl);
  assert.equal(setupUrl.pathname, "/owner-password-reset.html");
  const resetToken = setupUrl.searchParams.get("token");
  assert.match(resetToken, /^[A-Za-z0-9_-]{40,50}$/);

  const unknownAccountResponse = await requestReset("unknown@campuskavach.test");
  assert.equal(unknownAccountResponse.status, 200);
  assert.deepEqual(await unknownAccountResponse.json(), { resetRequested: true });
  assert.equal(setupEmails.length, 1);

  const invalidPasswordResponse = await fetch(`${baseUrl}/api/auth/owner/reset`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ token: resetToken, password: "weak" })
  });
  assert.equal(invalidPasswordResponse.status, 400);

  const resetPasswordResponse = await fetch(`${baseUrl}/api/auth/owner/reset`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ token: resetToken, password: "NewOwnerPass!2026" })
  });
  assert.equal(resetPasswordResponse.status, 200);
  assert.deepEqual(await resetPasswordResponse.json(), { reset: true });
  assert.equal((await fetch(`${baseUrl}/api/auth/me`, { headers: { Cookie: ownerCookie } })).status, 401);

  const oldPasswordLogin = await fetch(`${baseUrl}/api/auth/owner/login`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ email: "owner@campuskavach.test", password: "OwnerPass!2026" })
  });
  assert.equal(oldPasswordLogin.status, 401);
  const newPasswordLogin = await fetch(`${baseUrl}/api/auth/owner/login`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ email: "owner@campuskavach.test", password: "NewOwnerPass!2026" })
  });
  assert.equal(newPasswordLogin.status, 200);

  const replayResponse = await fetch(`${baseUrl}/api/auth/owner/reset`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ token: resetToken, password: "AnotherOwnerPass!2026" })
  });
  assert.equal(replayResponse.status, 400);

  failEmailDelivery = true;
  const failedDeliveryResponse = await requestReset("owner@campuskavach.test");
  assert.equal(failedDeliveryResponse.status, 200);
  assert.deepEqual(await failedDeliveryResponse.json(), { resetRequested: true });
  assert.equal(database.prepare("SELECT COUNT(*) AS count FROM institution_setup_tokens WHERE user_id = ? AND used_at IS NULL").get(ownerId).count, 0);

  const ownerLoginPage = await fetch(`${baseUrl}/owner-login.html`);
  assert.equal(ownerLoginPage.status, 200);
  assert.match(await ownerLoginPage.text(), /api\/owner\/request-reset/);
  const ownerResetPage = await fetch(`${baseUrl}/owner-password-reset.html`);
  assert.equal(ownerResetPage.status, 200);
  assert.match(await ownerResetPage.text(), /api\/auth\/owner\/reset/);
});

test("marketing pages have direct routes and shared navigation", async (t) => {
  const database = createDatabase(":memory:");
  const server = createBackendServer({ database, recordKey: Buffer.alloc(32, 31), runBackgroundJobs: false });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  t.after(async () => {
    await new Promise((resolve) => server.close(resolve));
    server.closeDatabase();
  });

  const baseUrl = `http://127.0.0.1:${server.address().port}`;
  const pages = [
    ["/features", "Features | CampusKavach"],
    ["/how-it-works", "How it works | CampusKavach"],
    ["/pricing", "Pricing and onboarding | CampusKavach"],
    ["/contact", "Contact | CampusKavach"],
    ["/login", "Choose your portal"]
  ];
  for (const [route, expectedTitle] of pages) {
    const response = await fetch(`${baseUrl}${route}`);
    assert.equal(response.status, 200, `${route} should be available directly`);
    assert.ok((await response.text()).includes(expectedTitle), `${route} should render the expected page`);
  }

  const homePage = await fetch(baseUrl);
  assert.equal(homePage.status, 200);
  assert.match(await homePage.text(), /href="\/features"/);
  const sharedStyles = await fetch(`${baseUrl}/assets/marketing-pages.css`);
  assert.equal(sharedStyles.status, 200);
  assert.match(sharedStyles.headers.get("content-type"), /text\/css/);
});

test("Neon SQL adapter converts SQLite placeholders, aliases, and ignore inserts", () => {
  assert.equal(
    toPostgresSql("SELECT institutions.name AS institutionName FROM institutions WHERE id = ? COLLATE NOCASE"),
    'SELECT institutions.name AS "institutionName" FROM institutions WHERE id = $1'
  );
  assert.equal(
    toPostgresSql("INSERT OR IGNORE INTO attendance_alerts (id, student_id) VALUES (?, ?)"),
    "INSERT INTO attendance_alerts (id, student_id) VALUES ($1, $2) ON CONFLICT DO NOTHING"
  );
});

test("existing paid fee cycles are backfilled into payment history", (t) => {
  const temporaryDirectory = mkdtempSync(path.join(tmpdir(), "campuskavach-payment-history-"));
  const databasePath = path.join(temporaryDirectory, "legacy.sqlite");
  let database = createDatabase(databasePath);
  t.after(() => {
    try { database?.close(); } catch {}
    rmSync(temporaryDirectory, { recursive: true, force: true });
  });
  const institutionId = randomUUID();
  const studentId = randomUUID();
  const feeCycleId = randomUUID();
  const paidAt = Date.now() - 60_000;
  database.prepare("INSERT INTO institutions (id, name) VALUES (?, ?)").run(institutionId, "Legacy Fees School");
  database.prepare("INSERT INTO students (id, institution_id, student_id, name) VALUES (?, ?, ?, ?)")
    .run(studentId, institutionId, "LEGACY-001", "Legacy Student");
  database.prepare(`
    INSERT INTO fee_cycles
      (id, institution_id, student_id, due_date, amount_paise, status, paid_at, created_at)
    VALUES (?, ?, ?, ?, ?, 'paid', ?, ?)
  `).run(feeCycleId, institutionId, studentId, "2026-01-01", 125000, paidAt, paidAt);
  database.close();

  database = createDatabase(databasePath);
  const legacyRecord = database.prepare(`
    SELECT fee_cycle_id AS feeCycleId, amount_paise AS amountPaise,
           payment_method AS paymentMethod, received_at AS receivedAt, recorded_by AS recordedBy
    FROM fee_payment_records WHERE fee_cycle_id = ?
  `).get(feeCycleId);
  assert.equal(legacyRecord.feeCycleId, feeCycleId);
  assert.equal(legacyRecord.amountPaise, 125000);
  assert.equal(legacyRecord.paymentMethod, "legacy");
  assert.equal(legacyRecord.receivedAt, paidAt);
  assert.equal(legacyRecord.recordedBy, null);
  database.close();
  database = null;
});

test("student CSV preview parses quoted cells and blocks duplicate or invalid rows", () => {
  const classes = [{ id: "class-1", sections: [{ id: "section-a", name: "A" }] }];
  const preview = prepareStudentCsvImport([
    "\uFEFFStudent ID,Name,Parent Name,Parent Phone,Joining Date,Monthly Fee,BLE Tag ID",
    'STU-001,"Doe, Jane",Guardian,+91 90000 00001,2026-01-15,100.50,TAG-001',
    "stu-001,Duplicate Student,,,+,0,",
    "STU-ARCHIVED,Archived Duplicate,,,+,0,"
  ].join("\r\n"), {
    features: {
      hostelManagement: false,
      schoolOperations: true,
      feeManagement: true,
      parentPortal: true,
      locationMonitoring: true
    },
    existingStudents: [{ studentId: "STU-ARCHIVED", archivedAt: 123, bleTagId: "OLD-TAG" }],
    classes,
    selectedClassId: "class-1",
    selectedSectionId: "section-a",
    today: "2026-01-20"
  });

  assert.equal(preview.rows[0].student.name, "Doe, Jane");
  assert.equal(preview.rows[0].student.monthlyFee, "100.50");
  assert.equal(preview.rows[0].student.sectionId, "section-a");
  assert.equal(preview.rows[0].status, "blocked");
  assert.match(preview.rows[0].errors.join(" "), /duplicated in this file/);
  assert.match(preview.rows[1].errors.join(" "), /YYYY-MM-DD/);
  assert.match(preview.rows[2].errors.join(" "), /already registered/);
  const disabledFeaturePreview = prepareStudentCsvImport(
    "studentId,name,joiningDate,monthlyFee,bleTagId\nSTU-OFF,Student,2026-01-15,45,TAG-OFF",
    {
      features: { schoolOperations: false, feeManagement: false, locationMonitoring: false },
      today: "2026-01-20"
    }
  );
  assert.equal(disabledFeaturePreview.rows[0].student.monthlyFee, "0");
  assert.match(disabledFeaturePreview.rows[0].errors.join(" "), /Fee management is not enabled/);
  assert.match(disabledFeaturePreview.rows[0].errors.join(" "), /Location monitoring is not enabled/);
  assert.throws(() => prepareStudentCsvImport('studentId,name,joiningDate\nSTU-1,"Unclosed,2026-01-01', {
    features: { schoolOperations: false },
    today: "2026-01-20"
  }), /unclosed quoted field/);
  assert.throws(() => prepareStudentCsvImport("studentId,name,joiningDate\nSTU-1,Student,2026-01-01", {
    features: { schoolOperations: true },
    classes,
    today: "2026-01-20"
  }), /Select a class and section/);
});

test("term marks CSV preview validates complete scored, absent, and exempt results", () => {
  const students = [
    { id: "one", studentId: "STU-001", name: "One Student" },
    { id: "two", studentId: "STU-002", name: "Two Student" },
    { id: "three", studentId: "STU-003", name: "Three Student" }
  ];
  const valid = prepareTermMarksCsvImport([
    "studentId,name,score,status,remark",
    "STU-001,One Student,84,scored,",
    "STU-002,Two Student,,absent,",
    "STU-003,Three Student,,exempt,Medical accommodation"
  ].join("\r\n"), { students, maximumScore: 100 });
  assert.equal(valid.ready, true);
  assert.deepEqual(valid.records, [
    { studentId: "one", score: 84, status: "scored", remark: "" },
    { studentId: "two", status: "absent", remark: "Absent" },
    { studentId: "three", status: "exempt", remark: "Medical accommodation" }
  ]);

  const invalid = prepareTermMarksCsvImport([
    "studentId,name,score,status,remark",
    "STU-001,One Student,101,scored,",
    "STU-001,One Student,,absent,",
    "STU-999,Unknown,,exempt,No record"
  ].join("\n"), { students, maximumScore: 100 });
  assert.equal(invalid.ready, false);
  assert.match(invalid.rows[0].errors.join(" "), /duplicated in this file/);
  assert.match(invalid.rows[0].errors.join(" "), /between zero and 100/);
  assert.match(invalid.rows[2].errors.join(" "), /not in this section/);
  assert.equal(invalid.missingStudents.length, 2);
  const missingExemptReason = prepareTermMarksCsvImport(
    "studentId,score,status,remark\nSTU-001,,exempt,",
    { students: [students[0]], maximumScore: 100 }
  );
  assert.match(missingExemptReason.rows[0].errors.join(" "), /needs a reason/);
});

test("institution feature selections are persisted and enforced", async (t) => {
  const database = createDatabase(":memory:");
  const ownerId = randomUUID();
  database.prepare("INSERT INTO users (id, email, password_hash, role) VALUES (?, ?, ?, 'owner')")
    .run(ownerId, "owner@features.test", await hashPassword("OwnerPass!2026"));

  const server = createBackendServer({ database, recordKey: Buffer.alloc(32, 29), runBackgroundJobs: false });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  t.after(async () => {
    await new Promise((resolve) => server.close(resolve));
    server.closeDatabase();
  });

  const baseUrl = `http://127.0.0.1:${server.address().port}`;
  const csvModuleResponse = await fetch(`${baseUrl}/lib/student-csv.mjs`);
  assert.equal(csvModuleResponse.status, 200);
  assert.match(csvModuleResponse.headers.get("content-type"), /javascript/);
  const termMarksCsvModuleResponse = await fetch(`${baseUrl}/lib/term-marks-csv.mjs`);
  assert.equal(termMarksCsvModuleResponse.status, 200);
  assert.match(termMarksCsvModuleResponse.headers.get("content-type"), /javascript/);

  const sharedStylesResponse = await fetch(`${baseUrl}/assets/site.css`);
  assert.equal(sharedStylesResponse.status, 200);
  assert.match(sharedStylesResponse.headers.get("content-type"), /text\/css/);
  const sharedScriptResponse = await fetch(`${baseUrl}/assets/site.js`);
  assert.equal(sharedScriptResponse.status, 200);
  assert.match(sharedScriptResponse.headers.get("content-type"), /javascript/);

  const ownerLogin = await fetch(`${baseUrl}/api/auth/owner/login`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ email: "owner@features.test", password: "OwnerPass!2026" })
  });
  assert.equal(ownerLogin.status, 200);
  const ownerCookie = ownerLogin.headers.get("set-cookie").split(";")[0];
  const features = {
    hostelManagement: false,
    schoolOperations: true,
    feeManagement: false,
    parentPortal: false,
    locationMonitoring: false
  };
  const registration = await fetch(`${baseUrl}/api/owner/institutions/register`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Cookie: ownerCookie },
    body: JSON.stringify({
      name: "Day School",
      type: "school",
      email: "admin@features.test",
      password: "SchoolPass!2026",
      features
    })
  });
  assert.equal(registration.status, 201, await registration.clone().text());
  const registrationBody = await registration.json();
  assert.deepEqual(registrationBody.institution.features, features);
  assert.equal(database.prepare("SELECT features_json FROM institutions WHERE id = ?")
    .get(registrationBody.institution.id).features_json, JSON.stringify(features));

  const institutionLogin = await fetch(`${baseUrl}/api/auth/institution/login`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ email: "admin@features.test", password: "SchoolPass!2026" })
  });
  assert.equal(institutionLogin.status, 200);
  const institutionCookie = institutionLogin.headers.get("set-cookie").split(";")[0];
  const sessionResponse = await fetch(`${baseUrl}/api/auth/me`, { headers: { Cookie: institutionCookie } });
  assert.deepEqual((await sessionResponse.json()).features, features);

  for (const route of [
    "/api/institution/rooms",
    "/api/institution/payments",
    "/api/institution/zones"
  ]) {
    const response = await fetch(`${baseUrl}${route}`, { headers: { Cookie: institutionCookie } });
    assert.equal(response.status, 403, `${route} should be disabled`);
  }
  const classesResponse = await fetch(`${baseUrl}/api/institution/classes`, {
    headers: { Cookie: institutionCookie }
  });
  assert.equal(classesResponse.status, 200);
  const notificationStatusResponse = await fetch(`${baseUrl}/api/institution/notifications/status`, {
    headers: { Cookie: institutionCookie }
  });
  assert.equal(notificationStatusResponse.status, 200);
  const notificationStatus = await notificationStatusResponse.json();
  assert.deepEqual(notificationStatus.inApp, { status: "available", deliveryEnabled: true });
  assert.deepEqual(notificationStatus.sms, { status: "provider_unconfigured", deliveryEnabled: false });
  assert.equal(notificationStatus.push.status, "provider_unconfigured");
  assert.equal(notificationStatus.push.deliveryEnabled, false);
  assert.deepEqual(notificationStatus.push.audiences, ["parents_guardians", "teachers_staff"]);
  assert.deepEqual(notificationStatus.push.events, [
    "attendance_changes", "class_announcements", "fee_due_reminders", "transport_updates"
  ]);
  assert.equal(notificationStatus.outboundDeliveryEnabled, false);
  assert.match(notificationStatus.nextStep, /FIREBASE_PUSH_ENABLED/);

  const feeStudentResponse = await fetch(`${baseUrl}/api/institution/students`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Cookie: institutionCookie },
    body: JSON.stringify({
      studentId: "DAY-001",
      name: "Test Student",
      joiningDate: dateInTimeZone(),
      monthlyFee: "100"
    })
  });
  assert.equal(feeStudentResponse.status, 403);

  const hostelStudentResponse = await fetch(`${baseUrl}/api/institution/students`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Cookie: institutionCookie },
    body: JSON.stringify({
      studentId: "DAY-002",
      name: "Another Student",
      joiningDate: dateInTimeZone(),
      monthlyFee: "0",
      room: "A / 1",
      bedNumber: 1
    })
  });
  assert.equal(hostelStudentResponse.status, 403);

  const taggedStudentResponse = await fetch(`${baseUrl}/api/institution/students`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Cookie: institutionCookie },
    body: JSON.stringify({
      studentId: "DAY-003",
      name: "Tagged Student",
      joiningDate: dateInTimeZone(),
      monthlyFee: "0",
      bleTagId: "tag-003"
    })
  });
  assert.equal(taggedStudentResponse.status, 403);

  const basicStudentResponse = await fetch(`${baseUrl}/api/institution/students`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Cookie: institutionCookie },
    body: JSON.stringify({
      studentId: "DAY-004",
      name: "Basic Student",
      joiningDate: dateInTimeZone(),
      monthlyFee: "0",
      status: "Outside"
    })
  });
  assert.equal(basicStudentResponse.status, 201);
  const createdStudent = (await basicStudentResponse.json()).student;
  for (const hiddenField of ["fee", "monthlyFeePaise", "reminder", "room", "bedNumber", "bleTagId", "status", "outsideSince"]) {
    assert.equal(Object.hasOwn(createdStudent, hiddenField), false, `${hiddenField} should be omitted`);
  }
});

test("fee reminders do not create cycles for institutions without fee management", async (t) => {
  const database = createDatabase(":memory:");
  t.after(() => database.close());
  const institutionId = randomUUID();
  database.prepare("INSERT INTO institutions (id, name, features_json) VALUES (?, ?, ?)")
    .run(institutionId, "Day School", JSON.stringify({
      hostelManagement: false,
      schoolOperations: true,
      feeManagement: false,
      parentPortal: false,
      locationMonitoring: false
    }));
  database.prepare(`
    INSERT INTO students (id, institution_id, student_id, name, joining_date, monthly_fee_paise)
    VALUES (?, ?, 'DAY-001', 'Test Student', '2026-03-15', 10000)
  `).run(randomUUID(), institutionId);

  const result = await processFeeReminders(database, {
    now: Date.parse("2026-04-15T06:30:00.000Z"),
    environment: {}
  });
  assert.deepEqual(result, { configured: false, cyclesCreated: 0, remindersSent: 0, remindersFailed: 0 });
  assert.equal(database.prepare("SELECT COUNT(*) AS count FROM fee_cycles").get().count, 0);
});

test("attendance alerts only target enabled hostel and parent features", async (t) => {
  const database = createDatabase(":memory:");
  t.after(() => database.close());
  const configurations = [
    { hostelManagement: false, parentPortal: false, expected: [] },
    { hostelManagement: true, parentPortal: false, expected: ["warden_2h"] },
    { hostelManagement: false, parentPortal: true, expected: ["parent_4h"] }
  ];
  const outsideSince = Date.now() - 5 * 60 * 60 * 1000;
  const institutionIds = [];

  for (const [index, configuration] of configurations.entries()) {
    const institutionId = randomUUID();
    institutionIds.push(institutionId);
    const studentId = randomUUID();
    database.prepare("INSERT INTO institutions (id, name, features_json) VALUES (?, ?, ?)")
      .run(institutionId, `Alert School ${index}`, JSON.stringify({
        hostelManagement: configuration.hostelManagement,
        schoolOperations: true,
        feeManagement: true,
        parentPortal: configuration.parentPortal,
        locationMonitoring: true
      }));
    database.prepare(`
      INSERT INTO students (id, institution_id, student_id, name, status, outside_since)
      VALUES (?, ?, ?, ?, 'Outside', ?)
    `).run(studentId, institutionId, `ALERT-${index}`, `Student ${index}`, outsideSince);
  }

  await processAttendanceAlerts(database, Date.now());
  const alerts = database.prepare(`
    SELECT institution_id, alert_type
    FROM attendance_alerts
    ORDER BY institution_id, alert_type
  `).all();
  for (const [index, configuration] of configurations.entries()) {
    assert.deepEqual(
      alerts.filter((alert) => alert.institution_id === institutionIds[index]).map((alert) => alert.alert_type),
      configuration.expected
    );
  }
});

test("fee cycles follow the joining-day anniversary and reminders repeat every 48 hours until paid", async (t) => {
  const database = createDatabase(":memory:");
  t.after(() => database.close());
  assert.equal(addMonthsClamped("2026-01-31", 1), "2026-02-28");
  assert.equal(addMonthsClamped("2028-01-31", 1), "2028-02-29");
  assert.equal(addMonthsClamped("2026-01-31", 2), "2026-03-31");
  assert.equal(parseMonthlyFeePaise("₹6,500.50"), 650050);
  assert.throws(() => parseMonthlyFeePaise("6500.999"), /valid monthly fee/);
  assert.equal(validateJoiningDate("2026-04-15", Date.parse("2026-04-15T06:30:00.000Z")), "2026-04-15");
  assert.throws(() => validateJoiningDate("2026-04-16", Date.parse("2026-04-15T06:30:00.000Z")), /cannot be in the future/);

  const institutionId = randomUUID();
  const studentId = randomUUID();
  database.prepare("INSERT INTO institutions (id, name) VALUES (?, ?)").run(institutionId, "Billing Test Hostel");
  database.prepare(`
    INSERT INTO students (id, institution_id, student_id, name, parent_name, parent_phone,
                          reminder_consent, fee, joining_date, monthly_fee_paise)
    VALUES (?, ?, 'BILL-1', 'Asha', 'Ravi', '+91 90000 00000', 1, '₹6,500.00', '2026-03-15', 650000)
  `).run(studentId, institutionId);

  const now = Date.parse("2026-04-15T06:30:00.000Z");
  const sentPayloads = [];
  const environment = {
    WHATSAPP_ACCESS_TOKEN: "test-token",
    WHATSAPP_PHONE_NUMBER_ID: "test-phone-id",
    WHATSAPP_FEE_TEMPLATE_NAME: "fee_due",
    WHATSAPP_FEE_TEMPLATE_LANGUAGE: "en_IN",
    WHATSAPP_GRAPH_API_VERSION: "v23.0"
  };
  const fetcher = async (url, options) => {
    sentPayloads.push({ url, body: JSON.parse(options.body) });
    return { ok: true, json: async () => ({ messages: [{ id: "wamid.test" }] }) };
  };

  const firstRun = await processFeeReminders(database, { now, environment, fetcher });
  assert.deepEqual(firstRun, { configured: true, cyclesCreated: 1, remindersSent: 1, remindersFailed: 0 });
  assert.equal(sentPayloads[0].body.to, "919000000000");
  assert.deepEqual(database.prepare("SELECT due_date FROM fee_cycles ORDER BY due_date").all().map((cycle) => cycle.due_date), [
    "2026-04-15"
  ]);

  database.prepare(`
    INSERT INTO students (id, institution_id, student_id, name, parent_phone, reminder_consent,
                          fee, joining_date, monthly_fee_paise)
    VALUES (?, ?, 'BILL-2', 'Mira', '+91 91111 11111', 0, '₹500.00', '2026-03-15', 50000)
  `).run(randomUUID(), institutionId);

  const nextDay = await processFeeReminders(database, { now: now + 24 * 60 * 60 * 1000, environment, fetcher });
  assert.equal(nextDay.remindersSent, 0);
  const alternateDay = await processFeeReminders(database, { now: now + 48 * 60 * 60 * 1000, environment, fetcher });
  assert.equal(alternateDay.remindersSent, 1);
  assert.equal(sentPayloads.length, 2);

  database.prepare("UPDATE fee_cycles SET status = 'paid', paid_at = ? WHERE due_date = '2026-04-15'").run(now + 48 * 60 * 60 * 1000);
  const afterPaid = await processFeeReminders(database, { now: now + 96 * 60 * 60 * 1000, environment, fetcher });
  assert.equal(afterPaid.remindersSent, 0);
  assert.equal(sentPayloads.length, 2);
  assert.equal(database.prepare(`
    SELECT SUM(fee_cycles.reminders_sent) AS sent
    FROM fee_cycles JOIN students ON students.id = fee_cycles.student_id
    WHERE students.student_id = 'BILL-2'
  `).get().sent, 0);

  const nextMonth = await processFeeReminders(database, {
    now: Date.parse("2026-05-15T06:30:00.000Z"),
    environment,
    fetcher
  });
  assert.equal(nextMonth.remindersSent, 1);
  assert.deepEqual(database.prepare("SELECT DISTINCT due_date FROM fee_cycles ORDER BY due_date").all().map((cycle) => cycle.due_date), [
    "2026-04-15",
    "2026-05-15"
  ]);
});

test("owner, institution, and parent flows use scoped sessions and private record fingerprints", async (t) => {
  const temporaryDirectory = mkdtempSync(path.join(tmpdir(), "campuskavach-test-"));
  const database = createDatabase(path.join(temporaryDirectory, "test.sqlite"));
  const ownerId = randomUUID();
  const ownerEmail = "owner@example.test";
  const ownerPassword = "Owner-test-passphrase-2026!";
  const ownerHash = await hashPassword(ownerPassword);
  database.prepare(`
    INSERT INTO users (id, email, password_hash, role, institution_id)
    VALUES (?, ?, ?, 'owner', NULL)
  `).run(ownerId, ownerEmail, ownerHash);

  const server = createBackendServer({
    database,
    recordKey: Buffer.alloc(32, 19),
    esslWebhookToken: "test-essl-token",
    bleGatewayToken: "test-ble-token",
    busGpsWebhookToken: "test-bus-gps-token"
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  t.after(async () => {
    await new Promise((resolve) => server.close(resolve));
    server.closeDatabase();
    rmSync(temporaryDirectory, { recursive: true, force: true });
  });

  const baseUrl = `http://127.0.0.1:${server.address().port}`;
  const post = (route, body, cookie) => fetch(`${baseUrl}${route}`, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      ...(cookie ? { Cookie: cookie } : {})
    },
    body: JSON.stringify(body)
  });
  const getJson = async (response) => ({ status: response.status, body: await response.json() });

  const html = await fetch(baseUrl);
  assert.equal(html.status, 200);
  assert.match(await html.text(), /CampusKavach/);

  const blockedProvisioning = await post("/api/owner/institutions", { name: "Northfield Campus" });
  assert.equal(blockedProvisioning.status, 401);

  const badLogin = await post("/api/auth/owner/login", { email: ownerEmail, password: "incorrect-passphrase" });
  assert.equal((await getJson(badLogin)).status, 401);

  const ownerLogin = await post("/api/auth/owner/login", { email: ownerEmail, password: ownerPassword });
  assert.equal(ownerLogin.status, 200);
  const ownerCookie = ownerLogin.headers.get("set-cookie").split(";")[0];
  assert.match(ownerCookie, /^ck_session=/);
  const ownerMe = await fetch(`${baseUrl}/api/auth/me`, { headers: { Cookie: ownerCookie } });
  assert.deepEqual(await ownerMe.json(), {
    authenticated: true,
    role: "owner",
    email: ownerEmail,
    institutionId: null,
    institutionName: null,
    features: null
  });

  const ownerDashboardResponse = await fetch(`${baseUrl}/api/owner/dashboard`, { headers: { Cookie: ownerCookie } });
  assert.equal(ownerDashboardResponse.status, 200);
  assert.deepEqual(await ownerDashboardResponse.json(), {
    ownerEmail: ownerEmail,
    counts: { total: 0, active: 0, inactive: 0 },
    institutions: []
  });

  const ownerDashboard = await fetch(`${baseUrl}/institution-dashboard.html`, {
    headers: { Cookie: ownerCookie },
    redirect: "manual"
  });
  assert.equal(ownerDashboard.status, 302);

  const institutionResponse = await post("/api/owner/institutions", { name: "Northfield Campus" }, ownerCookie);
  assert.equal(institutionResponse.status, 201);
  const institution = await institutionResponse.json();

  const staffResponse = await post(`/api/owner/institutions/${institution.id}/staff`, {
    email: "admin@northfield.example",
    password: "Institution-staff-passphrase-2026!"
  }, ownerCookie);
  assert.equal(staffResponse.status, 201);

  const staffLogin = await post("/api/auth/institution/login", {
    email: "admin@northfield.example",
    password: "Institution-staff-passphrase-2026!"
  });
  assert.equal(staffLogin.status, 200);
  const staffCookie = staffLogin.headers.get("set-cookie").split(";")[0];

  const studentResponse = await post("/api/institution/students", {
    name: "Jordan Lee",
    studentId: "ESSL-ATTENDANCE-1",
    bleTagId: "BLE-TAG-1001",
    joiningDate: addMonthsClamped(dateInTimeZone(), -1),
    monthlyFee: "6500.00",
    parentName: "Morgan Lee",
    parentPhone: "+1 555 010 0110",
    reminder: true
  }, staffCookie);
  assert.equal(studentResponse.status, 201);
  const registeredStudent = (await studentResponse.json()).student;
  assert.equal(registeredStudent.status, "Inside");
  assert.equal(registeredStudent.bleTagId, "BLE-TAG-1001");
  assert.equal(registeredStudent.monthlyFeePaise, 650000);
  assert.equal(registeredStudent.fee, "₹6,500.00");
  assert.equal(registeredStudent.joiningDate, addMonthsClamped(dateInTimeZone(), -1));
  const siblingResponse = await post("/api/institution/students", {
    name: "Casey Lee",
    studentId: "ESSL-ATTENDANCE-2",
    parentName: "Morgan Lee",
    parentPhone: "+1 555 010 0110"
  }, staffCookie);
  assert.equal(siblingResponse.status, 201);
  const registeredSibling = (await siblingResponse.json()).student;

  const paymentListResponse = await fetch(`${baseUrl}/api/institution/payments`, { headers: { Cookie: staffCookie } });
  assert.equal(paymentListResponse.status, 200);
  const paymentList = await paymentListResponse.json();
  assert.equal(paymentList.payments.length, 1);
  assert.equal(paymentList.payments[0].status, "pending");
  assert.equal(paymentList.payments[0].studentId, registeredStudent.studentId);
  assert.equal(paymentList.payments[0].amountPaise, 650000);
  assert.equal(paymentList.payments[0].dueDate, addMonthsClamped(registeredStudent.joiningDate, 1));
  const markPaidUrl = `/api/institution/payments/${paymentList.payments[0].id}/mark-paid`;
  const invalidPaymentMethod = await post(markPaidUrl, { paymentMethod: "bitcoin" }, staffCookie);
  assert.equal(invalidPaymentMethod.status, 400);
  const markPaidResponse = await post(markPaidUrl, {
    paymentMethod: "upi",
    reference: "UPI-7788",
    note: "Received at the school office"
  }, staffCookie);
  assert.equal(markPaidResponse.status, 200);
  const afterPaymentResponse = await fetch(`${baseUrl}/api/institution/payments`, { headers: { Cookie: staffCookie } });
  const recordedPayments = (await afterPaymentResponse.json()).payments;
  assert.equal(recordedPayments[0].status, "paid");
  assert.equal(recordedPayments[0].paymentMethod, "upi");
  assert.equal(recordedPayments[0].paymentReference, "UPI-7788");
  assert.equal(recordedPayments[0].paymentNote, "Received at the school office");
  assert.equal(recordedPayments[0].recordedBy, "admin@northfield.example");

  const outsideSince = Date.now() - 5 * 60 * 60 * 1000;
  const esslEvent = {
    institutionId: institution.id,
    studentId: registeredStudent.studentId,
    eventId: "essl-event-out-1",
    event: "OUT",
    occurredAt: outsideSince
  };
  const invalidEsslEvent = await fetch(`${baseUrl}/api/integrations/essl/events`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(esslEvent)
  });
  assert.equal(invalidEsslEvent.status, 401);

  const acceptedEsslEvent = await fetch(`${baseUrl}/api/integrations/essl/events`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Authorization: "Bearer test-essl-token" },
    body: JSON.stringify(esslEvent)
  });
  assert.equal(acceptedEsslEvent.status, 202);
  const twoHourThreshold = outsideSince + 2 * 60 * 60 * 1000;
  await processAttendanceAlerts(database, twoHourThreshold - 1);
  assert.equal(database.prepare("SELECT COUNT(*) AS count FROM attendance_alerts").get().count, 0);
  await processAttendanceAlerts(database, twoHourThreshold);
  assert.equal(database.prepare("SELECT COUNT(*) AS count FROM attendance_alerts").get().count, 1);
  await processAttendanceAlerts(database, twoHourThreshold + 1);
  assert.equal(database.prepare("SELECT alert_type FROM attendance_alerts").get().alert_type, "warden_2h");

  const fourHourThreshold = outsideSince + 4 * 60 * 60 * 1000;
  await processAttendanceAlerts(database, fourHourThreshold - 1);
  assert.equal(database.prepare("SELECT COUNT(*) AS count FROM attendance_alerts").get().count, 1);
  await processAttendanceAlerts(database, fourHourThreshold);
  assert.equal(database.prepare("SELECT COUNT(*) AS count FROM attendance_alerts").get().count, 2);
  await processAttendanceAlerts(database, fourHourThreshold + 1);
  const attendanceAlerts = database.prepare("SELECT alert_type, delivery_status FROM attendance_alerts ORDER BY alert_type")
    .all()
    .map((alert) => ({ alert_type: alert.alert_type, delivery_status: alert.delivery_status }));
  assert.deepEqual(attendanceAlerts, [
    { alert_type: "parent_4h", delivery_status: "pending" },
    { alert_type: "warden_2h", delivery_status: "not_applicable" }
  ]);

  const duplicateEsslEvent = await fetch(`${baseUrl}/api/integrations/essl/events`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Authorization: "Bearer test-essl-token" },
    body: JSON.stringify(esslEvent)
  });
  assert.deepEqual(await duplicateEsslEvent.json(), { accepted: true, duplicate: true });

  const parentAlertFeed = await fetch(`${baseUrl}/api/institution/attendance/alerts`, { headers: { Cookie: staffCookie } });
  const alertFeed = await parentAlertFeed.json();
  assert.equal(alertFeed.alerts.length, 2);
  assert.equal(alertFeed.alerts.find((alert) => alert.type === "parent_4h").deliveryStatus, "pending");

  const checkInEvent = await fetch(`${baseUrl}/api/integrations/essl/events`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Authorization: "Bearer test-essl-token" },
    body: JSON.stringify({ ...esslEvent, eventId: "essl-event-in-1", event: "IN", occurredAt: Date.now() })
  });
  assert.equal(checkInEvent.status, 202);
  const delayedOutsideEvent = await fetch(`${baseUrl}/api/integrations/essl/events`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Authorization: "Bearer test-essl-token" },
    body: JSON.stringify({ ...esslEvent, eventId: "essl-event-delayed-out", occurredAt: outsideSince + 1000 })
  });
  assert.equal(delayedOutsideEvent.status, 202);
  const bleEvent = {
    institutionId: institution.id,
    tagId: registeredStudent.bleTagId.toLowerCase(),
    eventId: "ble-event-out-1",
    event: "OUT",
    occurredAt: Date.now()
  };
  const unauthorizedBleEvent = await fetch(`${baseUrl}/api/integrations/ble/events`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(bleEvent)
  });
  assert.equal(unauthorizedBleEvent.status, 401);
  const acceptedBleEvent = await fetch(`${baseUrl}/api/integrations/ble/events`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Authorization: "Bearer test-ble-token" },
    body: JSON.stringify(bleEvent)
  });
  assert.equal(acceptedBleEvent.status, 202);
  assert.equal(database.prepare("SELECT status FROM students WHERE id = ?").get(registeredStudent.id).status, "Outside");
  const duplicateBleEvent = await fetch(`${baseUrl}/api/integrations/ble/events`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Authorization: "Bearer test-ble-token" },
    body: JSON.stringify(bleEvent)
  });
  assert.deepEqual(await duplicateBleEvent.json(), { accepted: true, duplicate: true });
  const bleCheckInEvent = await fetch(`${baseUrl}/api/integrations/ble/events`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Authorization: "Bearer test-ble-token" },
    body: JSON.stringify({ ...bleEvent, eventId: "ble-event-in-1", event: "IN", occurredAt: Date.now() + 1 })
  });
  assert.equal(bleCheckInEvent.status, 202);
  assert.equal(database.prepare("SELECT status FROM students WHERE id = ?").get(registeredStudent.id).status, "Inside");
  const currentRoster = await fetch(`${baseUrl}/api/institution/students`, { headers: { Cookie: staffCookie } });
  const attendanceStudent = (await currentRoster.json()).students.find((student) => student.id === registeredStudent.id);
  assert.equal(attendanceStudent.status, "Inside");
  assert.equal(attendanceStudent.outsideSince, null);

  const wardenAlert = alertFeed.alerts.find((alert) => alert.type === "warden_2h");
  const acknowledgeResponse = await post(`/api/institution/attendance/alerts/${wardenAlert.id}/acknowledge`, {}, staffCookie);
  assert.equal(acknowledgeResponse.status, 200);

  const parentLogin = await post("/api/parent/verify", {
    studentName: registeredStudent.name,
    studentId: registeredStudent.studentId,
    parentMobile: "+1 555 010 0110"
  });
  assert.equal(parentLogin.status, 200);
  const guardianSessionCookie = parentLogin.headers.get("set-cookie").split(";")[0];
  const linkedChildrenResponse = await fetch(`${baseUrl}/api/parent/children`, { headers: { Cookie: guardianSessionCookie } });
  const linkedChildren = await linkedChildrenResponse.json();
  assert.deepEqual(linkedChildren.children.map((child) => child.id).sort(), [registeredSibling.id, registeredStudent.id].sort());
  assert.equal(linkedChildren.children.find((child) => child.id === registeredStudent.id).status, "Inside");
  const parentPaymentHistoryResponse = await fetch(`${baseUrl}/api/parent/fees/history`, { headers: { Cookie: guardianSessionCookie } });
  assert.equal(parentPaymentHistoryResponse.status, 200);
  const parentPaymentHistory = await parentPaymentHistoryResponse.json();
  assert.equal(parentPaymentHistory.records.length, 1);
  assert.equal(parentPaymentHistory.records[0].studentId, registeredStudent.id);
  assert.equal(parentPaymentHistory.records[0].paymentMethod, "upi");
  assert.equal(parentPaymentHistory.records[0].reference, "UPI-7788");
  assert.equal("paymentNote" in parentPaymentHistory.records[0], false);
  const parentAttendanceAlerts = await fetch(`${baseUrl}/api/parent/attendance-alerts`, { headers: { Cookie: guardianSessionCookie } });
  assert.equal(parentAttendanceAlerts.status, 200);
  const parentAlertResult = await parentAttendanceAlerts.json();
  assert.equal(parentAlertResult.alerts.length, 1);
  assert.equal(parentAlertResult.alerts[0].type, "parent_4h");
  assert.equal(parentAlertResult.alerts[0].studentId, registeredStudent.studentId);
  assert.equal("parentPhone" in linkedChildren.children[0], false);

  const parentDashboard = await fetch(`${baseUrl}/parent-dashboard.html`, { headers: { Cookie: guardianSessionCookie }, redirect: "manual" });
  assert.equal(parentDashboard.status, 200);
  const parentDashboardHtml = await parentDashboard.text();
  assert.match(parentDashboardHtml, /Your children|Request permission/);
  assert.match(parentDashboardHtml, /Payment history/);

  const transportPage = await fetch(`${baseUrl}/institution-transport.html`, { headers: { Cookie: staffCookie }, redirect: "manual" });
  assert.equal(transportPage.status, 200);
  assert.match(await transportPage.text(), /Transport setup/);
  const routeResponse = await post("/api/institution/transport/routes", { name: "North Route" }, staffCookie);
  assert.equal(routeResponse.status, 201);
  const transportRoute = await routeResponse.json();
  const busResponse = await post("/api/institution/transport/buses", {
    routeId: transportRoute.id,
    vehicleNumber: "BUS-01"
  }, staffCookie);
  assert.equal(busResponse.status, 201);
  const transportBus = await busResponse.json();
  const stopResponse = await post("/api/institution/transport/stops", {
    routeId: transportRoute.id,
    name: "Central Stop",
    stopOrder: 1,
    scheduledArrivalTime: "08:10",
    latitude: 12.9716,
    longitude: 77.5946
  }, staffCookie);
  assert.equal(stopResponse.status, 201);
  const transportStop = await stopResponse.json();
  const assignmentResponse = await fetch(`${baseUrl}/api/institution/transport/assignments`, {
    method: "PUT",
    headers: { "Content-Type": "application/json", Cookie: staffCookie },
    body: JSON.stringify({ studentId: registeredStudent.id, busId: transportBus.id, stopId: transportStop.id })
  });
  assert.equal(assignmentResponse.status, 200);

  const busGpsEvent = {
    institutionId: institution.id,
    busId: transportBus.id,
    eventId: "bus-event-1",
    latitude: 12.9721,
    longitude: 77.5951,
    occurredAt: Date.now()
  };
  const sendBusGpsEvent = (event) => fetch(`${baseUrl}/api/integrations/bus-gps/locations`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Authorization: "Bearer test-bus-gps-token" },
    body: JSON.stringify(event)
  });
  const gpsAccepted = await sendBusGpsEvent(busGpsEvent);
  assert.equal(gpsAccepted.status, 202);
  const institutionTransportResponse = await fetch(`${baseUrl}/api/institution/transport`, { headers: { Cookie: staffCookie } });
  assert.equal(institutionTransportResponse.status, 200);
  const institutionTransport = await institutionTransportResponse.json();
  assert.equal(institutionTransport.routes[0].name, "North Route");
  assert.equal(institutionTransport.buses[0].locationStatus, "current");
  assert.equal(institutionTransport.buses[0].location.latitude, 12.9721);
  assert.equal(institutionTransport.assignments.find((item) => item.studentId === registeredStudent.id).stopId, transportStop.id);
  const gpsDuplicate = await sendBusGpsEvent(busGpsEvent);
  assert.equal(gpsDuplicate.status, 200);
  const duplicateGpsResult = await gpsDuplicate.json();
  assert.equal(duplicateGpsResult.accepted, false);
  assert.equal(duplicateGpsResult.duplicate, true);
  const staleGpsEvent = await sendBusGpsEvent({ ...busGpsEvent, eventId: "bus-event-old", occurredAt: busGpsEvent.occurredAt - 1 });
  assert.equal(staleGpsEvent.status, 409);
  const invalidGpsEvent = await sendBusGpsEvent({ ...busGpsEvent, eventId: "bus-event-invalid", latitude: 91 });
  assert.equal(invalidGpsEvent.status, 400);
  const missingGpsCoordinate = await sendBusGpsEvent({ ...busGpsEvent, eventId: "bus-event-missing-coordinate", latitude: "" });
  assert.equal(missingGpsCoordinate.status, 400);

  const parentTransportBeforePolicy = await fetch(`${baseUrl}/api/parent/transport`, { headers: { Cookie: guardianSessionCookie } });
  const unapprovedTransport = (await parentTransportBeforePolicy.json()).transport.find((item) => item.studentId === registeredStudent.id);
  assert.equal(unapprovedTransport.status, "school_policy_unconfirmed");
  assert.equal("routeName" in unapprovedTransport, false);
  const blockedBusConsent = await post("/api/parent/transport-consent", {
    studentId: registeredStudent.id,
    granted: true
  }, guardianSessionCookie);
  assert.equal(blockedBusConsent.status, 409);

  const policyApproval = await fetch(`${baseUrl}/api/institution/pilot-readiness/school-policy`, {
    method: "PUT",
    headers: { "Content-Type": "application/json", Cookie: staffCookie },
    body: JSON.stringify({
      status: "verified",
      evidenceNote: "School transport privacy policy approved for the parent pilot."
    })
  });
  assert.equal(policyApproval.status, 200);
  const busConsent = await post("/api/parent/transport-consent", {
    studentId: registeredStudent.id,
    granted: true
  }, guardianSessionCookie);
  assert.equal(busConsent.status, 200);
  const parentTransportAfterConsent = await fetch(`${baseUrl}/api/parent/transport`, { headers: { Cookie: guardianSessionCookie } });
  const visibleTransport = (await parentTransportAfterConsent.json()).transport.find((item) => item.studentId === registeredStudent.id);
  assert.equal(visibleTransport.status, "current");
  assert.equal(visibleTransport.vehicleNumber, "BUS-01");
  assert.equal(visibleTransport.scheduledArrivalTime, "08:10");
  assert.equal(visibleTransport.location.latitude, 12.9721);
  database.prepare("UPDATE bus_latest_locations SET occurred_at = ? WHERE institution_id = ? AND bus_id = ?")
    .run(Date.now() - 6 * 60 * 1000, institution.id, transportBus.id);
  const staleParentTransport = await fetch(`${baseUrl}/api/parent/transport`, { headers: { Cookie: guardianSessionCookie } });
  const staleTransport = (await staleParentTransport.json()).transport.find((item) => item.studentId === registeredStudent.id);
  assert.equal(staleTransport.status, "stale");
  assert.equal(staleTransport.location, null);
  const revokedBusConsent = await post("/api/parent/transport-consent", {
    studentId: registeredStudent.id,
    granted: false
  }, guardianSessionCookie);
  assert.equal(revokedBusConsent.status, 200);
  const parentTransportAfterRevocation = await fetch(`${baseUrl}/api/parent/transport`, { headers: { Cookie: guardianSessionCookie } });
  const hiddenTransport = (await parentTransportAfterRevocation.json()).transport.find((item) => item.studentId === registeredStudent.id);
  assert.equal(hiddenTransport.status, "sharing_off");
  assert.equal("vehicleNumber" in hiddenTransport, false);

  const requestStart = Date.now() + 60 * 60 * 1000;
  const unlinkedStudentResponse = await post("/api/institution/students", {
    name: "Taylor Unlinked",
    studentId: "ESSL-UNLINKED-1"
  }, staffCookie);
  const unlinkedStudent = (await unlinkedStudentResponse.json()).student;
  const blockedUnlinkedBusConsent = await post("/api/parent/transport-consent", {
    studentId: unlinkedStudent.id,
    granted: true
  }, guardianSessionCookie);
  assert.equal(blockedUnlinkedBusConsent.status, 403);
  const blockedPermission = await post("/api/parent/permission-requests", {
    studentId: unlinkedStudent.id,
    requestedFrom: requestStart,
    requestedUntil: requestStart + 2 * 60 * 60 * 1000,
    reason: "Family medical appointment"
  }, guardianSessionCookie);
  assert.equal(blockedPermission.status, 403);

  const permissionResponse = await post("/api/parent/permission-requests", {
    studentId: registeredStudent.id,
    requestedFrom: requestStart,
    requestedUntil: requestStart + 2 * 60 * 60 * 1000,
    reason: "Family medical appointment"
  }, guardianSessionCookie);
  assert.equal(permissionResponse.status, 201);
  const permissionRequestId = (await permissionResponse.json()).request.id;
  const permissionPage = await fetch(`${baseUrl}/institution-permissions.html`, { headers: { Cookie: staffCookie }, redirect: "manual" });
  assert.equal(permissionPage.status, 200);
  const staffRequests = await fetch(`${baseUrl}/api/institution/permission-requests`, { headers: { Cookie: staffCookie } });
  assert.equal((await staffRequests.json()).requests[0].id, permissionRequestId);

  const reviewResponse = await fetch(`${baseUrl}/api/institution/permission-requests/${permissionRequestId}`, {
    method: "PATCH",
    headers: { "Content-Type": "application/json", Cookie: staffCookie },
    body: JSON.stringify({ status: "approved", reviewNote: "Approved. Please return by the requested time." })
  });
  assert.equal(reviewResponse.status, 200);
  const parentRequests = await fetch(`${baseUrl}/api/parent/permission-requests`, { headers: { Cookie: guardianSessionCookie } });
  const parentRequestHistory = await parentRequests.json();
  assert.equal(parentRequestHistory.requests[0].status, "approved");
  assert.equal(parentRequestHistory.requests[0].reviewNote, "Approved. Please return by the requested time.");

  const staffDashboard = await fetch(`${baseUrl}/institution-dashboard.html`, {
    headers: { Cookie: staffCookie },
    redirect: "manual"
  });
  assert.equal(staffDashboard.status, 200);
  const dashboardHtml = await staffDashboard.text();
  assert.match(dashboardHtml, /Institution Dashboard/);
  assert.match(dashboardHtml, /Recommended setup order/);
  assert.doesNotMatch(dashboardHtml, /Campus layout overview/);
  assert.doesNotMatch(dashboardHtml, /A safer, calmer campus begins/);
  assert.doesNotMatch(dashboardHtml, /Student registration|Registered students/);

  const studentWorkspace = await fetch(`${baseUrl}/institution-students.html`, {
    headers: { Cookie: staffCookie },
    redirect: "manual"
  });
  assert.equal(studentWorkspace.status, 200);
  assert.match(await studentWorkspace.text(), /Student registration|Student workspace/);

  const paymentWorkspace = await fetch(`${baseUrl}/institution-payments.html`, {
    headers: { Cookie: staffCookie },
    redirect: "manual"
  });
  assert.equal(paymentWorkspace.status, 200);
  const paymentWorkspaceHtml = await paymentWorkspace.text();
  assert.match(paymentWorkspaceHtml, /Payment status/);
  assert.match(paymentWorkspaceHtml, /Payment history/);
  assert.match(paymentWorkspaceHtml, /Record a manual payment/);

  const roomDashboard = await fetch(`${baseUrl}/institution-rooms.html`, {
    headers: { Cookie: staffCookie },
    redirect: "manual"
  });
  assert.equal(roomDashboard.status, 200);
  assert.match(await roomDashboard.text(), /Room dashboard/);

  const studentDetailPage = await fetch(`${baseUrl}/student-detail.html?id=student-1`, {
    headers: { Cookie: staffCookie },
    redirect: "manual"
  });
  assert.equal(studentDetailPage.status, 200);
  const studentDetailHtml = await studentDetailPage.text();
  assert.match(studentDetailHtml, /Student detail|Student profile/i);

  const anonymousDashboard = await fetch(`${baseUrl}/institution-dashboard.html`, { redirect: "manual" });
  assert.equal(anonymousDashboard.status, 302);
  const anonymousStudents = await fetch(`${baseUrl}/institution-students.html`, { redirect: "manual" });
  assert.equal(anonymousStudents.status, 302);
  const anonymousPayments = await fetch(`${baseUrl}/institution-payments.html`, { redirect: "manual" });
  assert.equal(anonymousPayments.status, 302);
  const anonymousRooms = await fetch(`${baseUrl}/institution-rooms.html`, { redirect: "manual" });
  assert.equal(anonymousRooms.status, 302);
  const anonymousParentDashboard = await fetch(`${baseUrl}/parent-dashboard.html`, { redirect: "manual" });
  assert.equal(anonymousParentDashboard.status, 302);
  const anonymousPermissions = await fetch(`${baseUrl}/institution-permissions.html`, { redirect: "manual" });
  assert.equal(anonymousPermissions.status, 302);

  const record = {
    studentName: "Sample Student",
    studentId: "STU-1042",
    parentMobile: "+1 555 234 5678"
  };
  const recordResponse = await post("/api/institution/parent-records", record, staffCookie);
  assert.equal(recordResponse.status, 201);
  const storedRecord = database.prepare("SELECT * FROM parent_records").get();
  assert.equal(storedRecord.institution_id, institution.id);
  assert.doesNotMatch(JSON.stringify(storedRecord), /Sample Student|STU-1042|5552345678/);

  const mismatch = await post("/api/parent/verify", { ...record, parentMobile: "+1 555 000 0000" });
  assert.equal((await getJson(mismatch)).status, 401);

  const parentVerification = await post("/api/parent/verify", record);
  assert.equal(parentVerification.status, 200);
  const verification = await parentVerification.json();
  assert.deepEqual(verification, {
    verified: true,
    role: "parent",
    institutionName: "Northfield Campus"
  });
  const parentCookie = parentVerification.headers.get("set-cookie").split(";")[0];
  const parentMe = await fetch(`${baseUrl}/api/auth/me`, { headers: { Cookie: parentCookie } });
  const parentSession = await parentMe.json();
  assert.equal(parentSession.role, "parent");
  assert.equal(parentSession.institutionId, institution.id);

  const logout = await fetch(`${baseUrl}/api/auth/logout`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Cookie: parentCookie },
    body: "{}"
  });
  assert.equal(logout.status, 200);
  const afterLogout = await fetch(`${baseUrl}/api/auth/me`, { headers: { Cookie: parentCookie } });
  assert.equal(afterLogout.status, 401);

  const blockedInstitutionDelete = await fetch(`${baseUrl}/api/owner/institutions/${institution.id}`, {
    method: "DELETE",
    headers: { Cookie: staffCookie },
    redirect: "manual"
  });
  assert.equal(blockedInstitutionDelete.status, 401);

  const deleteInstitution = await fetch(`${baseUrl}/api/owner/institutions/${institution.id}`, {
    method: "DELETE",
    headers: { Cookie: ownerCookie }
  });
  assert.equal(deleteInstitution.status, 200);
  assert.equal(database.prepare("SELECT COUNT(*) AS count FROM institutions WHERE id = ?").get(institution.id).count, 0);
  assert.equal(database.prepare("SELECT COUNT(*) AS count FROM students WHERE institution_id = ?").get(institution.id).count, 0);
  assert.equal(database.prepare("SELECT COUNT(*) AS count FROM permission_requests WHERE institution_id = ?").get(institution.id).count, 0);
  const revokedParentSession = await fetch(`${baseUrl}/api/auth/me`, { headers: { Cookie: guardianSessionCookie } });
  assert.equal(revokedParentSession.status, 401);
});

test("institution reset links and layout setup work for campus planning", async (t) => {
  const temporaryDirectory = mkdtempSync(path.join(tmpdir(), "campuskavach-layout-test-"));
  const database = createDatabase(path.join(temporaryDirectory, "layout.sqlite"));
  const ownerId = randomUUID();
  const institutionId = randomUUID();
  const userId = randomUUID();
  database.prepare("INSERT INTO institutions (id, name, is_active) VALUES (?, ?, 1)").run(institutionId, "Riverdale Academy");
  database.prepare(`
    INSERT INTO users (id, email, password_hash, role, institution_id, email_verified)
    VALUES (?, ?, ?, 'institution', ?, 1)
  `).run(userId, "admin@riverdale.test", await hashPassword("StrongPass!2026"), institutionId);
  database.prepare("INSERT INTO users (id, email, password_hash, role, institution_id) VALUES (?, ?, ?, 'owner', NULL)")
    .run(ownerId, "owner@riverdale.test", await hashPassword("OwnerPass!2026"));

  const setupEmails = [];
  const server = createBackendServer({
    database,
    recordKey: Buffer.alloc(32, 23),
    sendSetupEmail: async (message) => setupEmails.push(message)
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  t.after(async () => {
    await new Promise((resolve) => server.close(resolve));
    server.closeDatabase();
    rmSync(temporaryDirectory, { recursive: true, force: true });
  });

  const baseUrl = `http://127.0.0.1:${server.address().port}`;
  const loginResponse = await fetch(`${baseUrl}/api/auth/institution/login`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ email: "admin@riverdale.test", password: "StrongPass!2026" })
  });
  assert.equal(loginResponse.status, 200);
  const institutionCookie = loginResponse.headers.get("set-cookie").split(";")[0];

  const ownerLoginResponse = await fetch(`${baseUrl}/api/auth/owner/login`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ email: "owner@riverdale.test", password: "OwnerPass!2026" })
  });
  assert.equal(ownerLoginResponse.status, 200);
  const ownerCookie = ownerLoginResponse.headers.get("set-cookie").split(";")[0];

  const weakPasswordRegistration = await fetch(`${baseUrl}/api/owner/institutions/register`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Cookie: ownerCookie },
    body: JSON.stringify({
      name: "Invalid Institution",
      type: "school",
      email: "admin@invalid.test",
      password: "weak"
    })
  });
  assert.equal(weakPasswordRegistration.status, 400);
  assert.equal(database.prepare("SELECT id FROM institutions WHERE name = ?").get("Invalid Institution"), undefined);

  const registerResponse = await fetch(`${baseUrl}/api/owner/institutions/register`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Cookie: ownerCookie },
    body: JSON.stringify({
      name: "Lakeside Hostel",
      type: "hostel",
      email: "admin@lakeside.test",
      password: "InstitutionPass!2026"
    })
  });
  assert.equal(registerResponse.status, 201, await registerResponse.clone().text());
  const registrationBody = await registerResponse.json();
  assert.equal(registrationBody.credentialsSet, true);
  assert.equal(Object.hasOwn(registrationBody, "setupUrl"), false);
  assert.equal(Object.hasOwn(registrationBody, "password"), false);
  assert.equal(setupEmails.length, 0);
  const provisionedUser = database.prepare("SELECT password_hash, email_verified FROM users WHERE email = ?").get("admin@lakeside.test");
  assert.equal(provisionedUser.email_verified, 1);
  assert.notEqual(provisionedUser.password_hash, "InstitutionPass!2026");

  const institutionLogin = await fetch(`${baseUrl}/api/auth/institution/login`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ email: "admin@lakeside.test", password: "InstitutionPass!2026" })
  });
  assert.equal(institutionLogin.status, 200);

  const resetResponse = await fetch(`${baseUrl}/api/institution/request-reset`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ email: "admin@riverdale.test" })
  });
  assert.equal(resetResponse.status, 200);
  const resetBody = await resetResponse.json();
  assert.deepEqual(resetBody, { resetRequested: true });
  assert.equal(Object.hasOwn(resetBody, "setupUrl"), false);
  assert.equal(setupEmails.length, 1);
  assert.equal(setupEmails[0].to, "admin@riverdale.test");

  const unknownResetResponse = await fetch(`${baseUrl}/api/institution/request-reset`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ email: "unknown@riverdale.test" })
  });
  assert.deepEqual(await unknownResetResponse.json(), resetBody);
  assert.equal(setupEmails.length, 1);

  const layoutResponse = await fetch(`${baseUrl}/api/institution/layout`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Cookie: institutionCookie },
    body: JSON.stringify({
      type: "hostel",
      floors: [{
        name: "Ground Floor",
        rooms: [{ name: "G-101", capacity: 4, sharing: "double" }]
      }]
    })
  });
  assert.equal(layoutResponse.status, 403);
  const layoutBody = await layoutResponse.json();
  assert.match(layoutBody.error, /owner.*layout|layout.*owner/i);

  const storedLayout = database.prepare("SELECT layout_config FROM institutions WHERE id = ?").get(institutionId);
  assert.doesNotMatch(storedLayout.layout_config || "", /Ground Floor|G-101/);
  assert.doesNotMatch(storedLayout.layout_config || "", /"type"\s*:\s*"hostel"/);
});

test("owner can manage institution layout configuration and institution dashboard stays read-only", async (t) => {
  const temporaryDirectory = mkdtempSync(path.join(tmpdir(), "campuskavach-owner-layout-test-"));
  const database = createDatabase(path.join(temporaryDirectory, "owner-layout.sqlite"));
  const ownerId = randomUUID();
  const institutionId = randomUUID();
  const adminId = randomUUID();
  database.prepare("INSERT INTO institutions (id, name, institution_type, layout_config, is_active) VALUES (?, ?, 'hostel', '{}', 1)")
    .run(institutionId, "Northfield Campus");
  database.prepare("INSERT INTO users (id, email, password_hash, role, institution_id, email_verified) VALUES (?, ?, ?, 'institution', ?, 1)")
    .run(adminId, "admin@northfield.test", await hashPassword("StrongPass!2026"), institutionId);
  database.prepare("INSERT INTO users (id, email, password_hash, role, institution_id) VALUES (?, ?, ?, 'owner', NULL)")
    .run(ownerId, "owner@northfield.test", await hashPassword("OwnerPass!2026"));

  const server = createBackendServer({ database, recordKey: Buffer.alloc(32, 21) });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  t.after(async () => {
    await new Promise((resolve) => server.close(resolve));
    server.closeDatabase();
    rmSync(temporaryDirectory, { recursive: true, force: true });
  });

  const baseUrl = `http://127.0.0.1:${server.address().port}`;
  const ownerLogin = await fetch(`${baseUrl}/api/auth/owner/login`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ email: "owner@northfield.test", password: "OwnerPass!2026" })
  });
  assert.equal(ownerLogin.status, 200);
  const ownerCookie = ownerLogin.headers.get("set-cookie").split(";")[0];

  const layoutGet = await fetch(`${baseUrl}/api/owner/institutions/${institutionId}/layout`, {
    headers: { Cookie: ownerCookie }
  });
  assert.equal(layoutGet.status, 200);
  assert.deepEqual(await layoutGet.json(), {
    type: "hostel",
    floors: []
  });

  const layoutUpdate = await fetch(`${baseUrl}/api/owner/institutions/${institutionId}/layout`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Cookie: ownerCookie },
    body: JSON.stringify({
      type: "hostel",
      floors: [{ name: "Floor A", rooms: [{ name: "A-101", capacity: 2, sharing: "double" }] }]
    })
  });
  assert.equal(layoutUpdate.status, 200);
  const updatedLayout = await layoutUpdate.json();
  assert.equal(updatedLayout.type, "hostel");
  assert.equal(updatedLayout.floors[0].rooms[0].name, "A-101");

  const institutionLogin = await fetch(`${baseUrl}/api/auth/institution/login`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ email: "admin@northfield.test", password: "StrongPass!2026" })
  });
  assert.equal(institutionLogin.status, 200);
  const institutionCookie = institutionLogin.headers.get("set-cookie").split(";")[0];
  const initialFreeRooms = await fetch(`${baseUrl}/api/institution/rooms/available`, { headers: { Cookie: institutionCookie } });
  const freeRoomResult = await initialFreeRooms.json();
  assert.deepEqual(freeRoomResult.rooms, [{
    value: "Floor A / A-101",
    floor: "Floor A",
    name: "A-101",
    capacity: 2,
    occupied: 0,
    available: 2,
    bedNumbers: [1, 2]
  }]);

  const firstBedAssignment = await fetch(`${baseUrl}/api/institution/students`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Cookie: institutionCookie },
    body: JSON.stringify({ name: "NORTHFIELD-1", studentId: "NORTHFIELD-1", room: "Floor A / A-101", bedNumber: 1 })
  });
  assert.equal(firstBedAssignment.status, 201);
  const firstAssignedStudent = (await firstBedAssignment.json()).student;
  assert.equal(firstAssignedStudent.bedNumber, 1);

  const editAvailableRooms = await fetch(`${baseUrl}/api/institution/rooms/available?studentId=${firstAssignedStudent.id}`, {
    headers: { Cookie: institutionCookie }
  });
  const editRoomResult = await editAvailableRooms.json();
  assert.deepEqual(editRoomResult.rooms[0].bedNumbers, [1, 2]);

  const duplicateBedAssignment = await fetch(`${baseUrl}/api/institution/students`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Cookie: institutionCookie },
    body: JSON.stringify({ name: "NORTHFIELD-DUPLICATE", studentId: "NORTHFIELD-DUPLICATE", room: "Floor A / A-101", bedNumber: 1 })
  });
  assert.equal(duplicateBedAssignment.status, 409);

  const availableAfterFirstAssignment = await fetch(`${baseUrl}/api/institution/rooms/available`, { headers: { Cookie: institutionCookie } });
  assert.deepEqual((await availableAfterFirstAssignment.json()).rooms[0].bedNumbers, [2]);

  const secondBedAssignment = await fetch(`${baseUrl}/api/institution/students`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Cookie: institutionCookie },
    body: JSON.stringify({ name: "NORTHFIELD-2", studentId: "NORTHFIELD-2", room: "Floor A / A-101", bedNumber: 2 })
  });
  assert.equal(secondBedAssignment.status, 201);

  const duplicateBedEdit = await fetch(`${baseUrl}/api/institution/students/${firstAssignedStudent.id}`, {
    method: "PATCH",
    headers: { "Content-Type": "application/json", Cookie: institutionCookie },
    body: JSON.stringify({ name: "NORTHFIELD-1", studentId: "NORTHFIELD-1", room: "Floor A / A-101", bedNumber: 2 })
  });
  assert.equal(duplicateBedEdit.status, 409);
  const overbooked = await fetch(`${baseUrl}/api/institution/students`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Cookie: institutionCookie },
    body: JSON.stringify({ name: "NORTHFIELD-3", studentId: "NORTHFIELD-3", room: "Floor A / A-101" })
  });
  assert.equal(overbooked.status, 409);
  const noFreeRooms = await fetch(`${baseUrl}/api/institution/rooms/available`, { headers: { Cookie: institutionCookie } });
  assert.deepEqual((await noFreeRooms.json()).rooms, []);
  const roomDashboardResponse = await fetch(`${baseUrl}/api/institution/rooms`, { headers: { Cookie: institutionCookie } });
  const roomDashboard = await roomDashboardResponse.json();
  assert.deepEqual(roomDashboard.summary, { floors: 1, rooms: 1, beds: 2, occupied: 2, available: 0 });
  assert.deepEqual(roomDashboard.floors[0].rooms[0].occupants.map((occupant) => occupant.studentId), ["NORTHFIELD-1", "NORTHFIELD-2"]);

  const institutionDashboard = await fetch(`${baseUrl}/institution-dashboard.html`, { headers: { Cookie: ownerCookie }, redirect: "manual" });
  assert.equal(institutionDashboard.status, 302);
  const institutionView = await fetch(`${baseUrl}/institution-dashboard.html`, {
    headers: { Cookie: `ck_session=${Buffer.from("dummy").toString("base64")}` },
    redirect: "manual"
  });
  const dashboardHtml = await institutionView.text();
  assert.doesNotMatch(dashboardHtml, /Add floor|Save layout|data-room-name-editor/i);
});

test("school classes, zone attendance, parent location consent, and leave review are institution-scoped", async (t) => {
  const database = createDatabase(":memory:");
  const institutionId = randomUUID();
  const ownerId = randomUUID();
  const password = "School-test-passphrase-2026!";
  database.prepare("INSERT INTO institutions (id, name, institution_type) VALUES (?, ?, 'school')")
    .run(institutionId, "School Test");
  database.prepare("INSERT INTO users (id, email, password_hash, role, institution_id) VALUES (?, ?, ?, 'institution', ?)")
    .run(ownerId, "school@example.test", await hashPassword(password), institutionId);

  const server = createBackendServer({
    database,
    recordKey: Buffer.alloc(32, 29),
    bleGatewayToken: "school-zone-test-token"
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  t.after(async () => {
    await new Promise((resolve) => server.close(resolve));
    await server.closeDatabase();
  });

  const baseUrl = `http://127.0.0.1:${server.address().port}`;
  const request = (route, method = "GET", body, cookie, token) => fetch(`${baseUrl}${route}`, {
    method,
    headers: {
      ...(body === undefined ? {} : { "Content-Type": "application/json" }),
      ...(cookie ? { Cookie: cookie } : {}),
      ...(token ? { Authorization: `Bearer ${token}` } : {})
    },
    ...(body === undefined ? {} : { body: JSON.stringify(body) })
  });
  const login = await request("/api/auth/institution/login", "POST", { email: "school@example.test", password });
  assert.equal(login.status, 200);
  const institutionCookie = login.headers.get("set-cookie").split(";")[0];

  const classResponse = await request("/api/institution/classes", "POST", { name: "Grade 7" }, institutionCookie);
  assert.equal(classResponse.status, 201);
  const schoolClass = (await classResponse.json()).class;
  const section = { id: schoolClass.defaultSectionId };

  const gateResponse = await request("/api/institution/zones", "POST", { name: "Main gate", type: "gate" }, institutionCookie);
  const classroomResponse = await request("/api/institution/zones", "POST", { name: "Grade 7 room", type: "classroom" }, institutionCookie);
  assert.equal(gateResponse.status, 201);
  assert.equal(classroomResponse.status, 201);
  const gate = (await gateResponse.json()).zone;
  const classroom = (await classroomResponse.json()).zone;

  const today = dateInTimeZone(Date.now(), "Asia/Kolkata");
  const dayOfWeek = new Date(`${today}T00:00:00Z`).getUTCDay();
  const timetableResponse = await request("/api/institution/timetable", "POST", {
    sectionId: section.id,
    subject: "Mathematics",
    zoneId: classroom.id,
    dayOfWeek,
    startsAt: "00:00",
    endsAt: "23:59"
  }, institutionCookie);
  assert.equal(timetableResponse.status, 201);
  const overlapResponse = await request("/api/institution/timetable", "POST", {
    sectionId: section.id,
    subject: "Science",
    dayOfWeek,
    startsAt: "08:00",
    endsAt: "09:00"
  }, institutionCookie);
  assert.equal(overlapResponse.status, 409);

  const parentPhone = "+91 90000 00000";
  const studentResponse = await request("/api/institution/students", "POST", {
    name: "Asha Student",
    studentId: "SCHOOL-1",
    bleTagId: "SCHOOL-BLE-1",
    classId: schoolClass.id,
    sectionId: section.id,
    joiningDate: addMonthsClamped(today, -1),
    monthlyFee: "100.00",
    parentName: "Guardian",
    parentPhone
  }, institutionCookie);
  assert.equal(studentResponse.status, 201);
  const student = (await studentResponse.json()).student;
  assert.equal(student.classId, schoolClass.id);

  const secondStudentResponse = await request("/api/institution/students", "POST", {
    name: "Ravi Student",
    studentId: "SCHOOL-2",
    bleTagId: "SCHOOL-BLE-2",
    classId: schoolClass.id,
    sectionId: section.id,
    joiningDate: today
  }, institutionCookie);
  assert.equal(secondStudentResponse.status, 201);
  const secondStudent = (await secondStudentResponse.json()).student;
  const eventTime = Date.now() - 3_000;
  const zoneEvent = async (studentTag, eventId, zoneId, event, occurredAt) => request(
    "/api/integrations/ble/zones",
    "POST",
    { institutionId, tagId: studentTag, eventId, zoneId, event, occurredAt },
    undefined,
    "school-zone-test-token"
  );
  assert.equal((await zoneEvent(student.bleTagId, "school-gate-1", gate.id, "ENTER", eventTime)).status, 202);
  assert.equal((await zoneEvent(student.bleTagId, "classroom-1", classroom.id, "ENTER", eventTime + 1_000)).status, 202);
  assert.equal((await zoneEvent(secondStudent.bleTagId, "school-gate-2", gate.id, "ENTER", eventTime + 1_500)).status, 202);
  const unauthenticatedHeartbeat = await request("/api/integrations/ble/heartbeat", "POST", {
    institutionId,
    zoneId: classroom.id,
    gatewayId: "classroom-reader-1"
  });
  assert.equal(unauthenticatedHeartbeat.status, 401);
  const readerHeartbeat = await request("/api/integrations/ble/heartbeat", "POST", {
    institutionId,
    zoneId: classroom.id,
    gatewayId: "classroom-reader-1"
  }, undefined, "school-zone-test-token");
  assert.equal(readerHeartbeat.status, 202);
  const configuredZones = await request("/api/institution/zones", "GET", undefined, institutionCookie);
  assert.equal((await configuredZones.json()).zones.find((zone) => zone.id === classroom.id).readerStatus.status, "online");
  const attendanceResponse = await request(`/api/institution/class-attendance?date=${today}`, "GET", undefined, institutionCookie);
  assert.equal(attendanceResponse.status, 200);
  const attendance = (await attendanceResponse.json()).attendance[0];
  assert.equal(attendance.readerStatus.status, "online");
  assert.equal(attendance.counts.present, 1);
  assert.equal(attendance.counts.missedClass, 1);
  assert.equal(attendance.students.find((record) => record.id === student.id).status, "present");
  assert.equal(attendance.students.find((record) => record.id === secondStudent.id).status, "missed_class");

  const parentLogin = await request("/api/parent/verify", "POST", {
    studentName: "Asha Student",
    studentId: "SCHOOL-1",
    parentMobile: parentPhone
  });
  assert.equal(parentLogin.status, 200);
  const parentCookie = parentLogin.headers.get("set-cookie").split(";")[0];
  const hiddenClassroomPresence = await request("/api/parent/classroom-presence", "GET", undefined, parentCookie);
  assert.equal((await hiddenClassroomPresence.json()).presence[0].status, "sharing_off");
  const hiddenLocation = await request("/api/parent/locations", "GET", undefined, parentCookie);
  assert.equal((await hiddenLocation.json()).locations[0].consentGranted, false);
  const consentResponse = await request("/api/parent/location-consent", "POST", {
    studentId: student.id,
    granted: true
  }, parentCookie);
  assert.equal(consentResponse.status, 200);
  const sharedLocation = await request("/api/parent/locations", "GET", undefined, parentCookie);
  const parentLocation = (await sharedLocation.json()).locations.find((location) => location.studentId === student.id);
  assert.equal(parentLocation.consentGranted, true);
  assert.equal(parentLocation.location.zoneName, "Grade 7 room");
  const sharedClassroomPresence = await request("/api/parent/classroom-presence", "GET", undefined, parentCookie);
  const parentClassroomPresence = (await sharedClassroomPresence.json()).presence[0];
  assert.equal(parentClassroomPresence.status, "in_classroom");
  assert.equal(parentClassroomPresence.subject, "Mathematics");
  assert.equal(parentClassroomPresence.roomName, "Grade 7 room");
  database.prepare("UPDATE zone_reader_heartbeats SET last_seen_at = ? WHERE zone_id = ?")
    .run(Date.now() - 6 * 60 * 1000, classroom.id);
  const offlineClassAttendance = await request(`/api/institution/class-attendance?date=${today}`, "GET", undefined, institutionCookie);
  const offlinePeriod = (await offlineClassAttendance.json()).attendance[0];
  assert.equal(offlinePeriod.readerStatus.status, "offline");
  assert.equal(offlinePeriod.counts.present, 0);
  assert.equal(offlinePeriod.counts.unverified, 2);
  const offlineParentPresence = await request("/api/parent/classroom-presence", "GET", undefined, parentCookie);
  assert.equal((await offlineParentPresence.json()).presence[0].status, "reader_offline");
  assert.equal((await request("/api/integrations/ble/heartbeat", "POST", {
    institutionId,
    zoneId: classroom.id,
    gatewayId: "classroom-reader-1"
  }, undefined, "school-zone-test-token")).status, 202);
  const invalidConsent = await request("/api/parent/location-consent", "POST", {
    studentId: secondStudent.id,
    granted: true
  }, parentCookie);
  assert.equal(invalidConsent.status, 403);

  const parentFeesResponse = await request("/api/parent/fees", "GET", undefined, parentCookie);
  assert.equal(parentFeesResponse.status, 200);
  const parentFees = (await parentFeesResponse.json()).fees;
  assert.equal(parentFees.length, 1);
  const expectedPaymentDate = new Date(Date.now() + 2 * 24 * 60 * 60 * 1000).toISOString().slice(0, 10);
  const feeReply = await request("/api/parent/fee-responses", "POST", {
    studentId: student.id,
    feeCycleId: parentFees[0].feeCycleId,
    expectedPaymentDate,
    remark: "I will pay after salary credit."
  }, parentCookie);
  assert.equal(feeReply.status, 201);
  const institutionPayments = await request("/api/institution/payments", "GET", undefined, institutionCookie);
  const paymentData = await institutionPayments.json();
  assert.equal(paymentData.payments[0].parentRemark, "I will pay after salary credit.");
  assert.equal(paymentData.payments[0].expectedPaymentDate, expectedPaymentDate);
  assert.equal(paymentData.classSummary[0].unpaidDues, 1);

  const startsAt = Date.now() + 60 * 60 * 1000;
  const leaveResponse = await request("/api/parent/leave-requests", "POST", {
    studentId: student.id,
    leaveType: "medical",
    startsAt,
    endsAt: startsAt + 2 * 60 * 60 * 1000,
    reason: "Medical appointment",
    pickupPerson: "Guardian",
    pickupPhone: parentPhone
  }, parentCookie);
  assert.equal(leaveResponse.status, 201);
  const leave = (await leaveResponse.json()).request;
  const institutionLeaves = await request("/api/institution/leave-requests", "GET", undefined, institutionCookie);
  assert.equal((await institutionLeaves.json()).requests.length, 1);
  const review = await request(`/api/institution/leave-requests/${leave.id}`, "PATCH", {
    status: "approved",
    reviewNote: "Approved by school office."
  }, institutionCookie);
  assert.equal(review.status, 200);
  const parentLeaves = await request("/api/parent/leave-requests", "GET", undefined, parentCookie);
  assert.equal((await parentLeaves.json()).requests[0].status, "approved");

  const retainedBeforeArchive = {
    fees: database.prepare("SELECT COUNT(*) AS count FROM fee_cycles WHERE student_id = ?").get(student.id).count,
    leaves: database.prepare("SELECT COUNT(*) AS count FROM leave_requests WHERE student_id = ?").get(student.id).count,
    zoneEvents: database.prepare("SELECT COUNT(*) AS count FROM zone_events WHERE student_id = ?").get(student.id).count
  };
  assert.equal(database.prepare("SELECT COUNT(*) AS count FROM student_enrollments WHERE student_id = ? AND ended_at IS NULL").get(student.id).count, 1);
  const archiveResponse = await request(`/api/institution/students/${student.id}`, "DELETE", undefined, institutionCookie);
  assert.equal(archiveResponse.status, 200);
  const activeSectionRoster = await request(
    `/api/institution/students?classId=${schoolClass.id}&sectionId=${section.id}`,
    "GET",
    undefined,
    institutionCookie
  );
  assert.deepEqual((await activeSectionRoster.json()).students.map((record) => record.id), [secondStudent.id]);
  const archivedSectionRoster = await request(
    `/api/institution/students?classId=${schoolClass.id}&sectionId=${section.id}&includeArchived=true`,
    "GET",
    undefined,
    institutionCookie
  );
  const archivedRecord = (await archivedSectionRoster.json()).students.find((record) => record.id === student.id);
  assert.equal(archivedRecord.archivedAt !== null, true);
  assert.equal(archivedRecord.classId, schoolClass.id);
  assert.equal(database.prepare("SELECT COUNT(*) AS count FROM students WHERE id = ?").get(student.id).count, 1);
  assert.equal(database.prepare("SELECT COUNT(*) AS count FROM fee_cycles WHERE student_id = ?").get(student.id).count, retainedBeforeArchive.fees);
  assert.equal(database.prepare("SELECT COUNT(*) AS count FROM leave_requests WHERE student_id = ?").get(student.id).count, retainedBeforeArchive.leaves);
  assert.equal(database.prepare("SELECT COUNT(*) AS count FROM zone_events WHERE student_id = ?").get(student.id).count, retainedBeforeArchive.zoneEvents);
  assert.equal(database.prepare("SELECT ended_at IS NOT NULL AS ended FROM student_enrollments WHERE student_id = ?").get(student.id).ended, 1);
  const historicalAttendance = await request(`/api/institution/class-attendance?date=${today}`, "GET", undefined, institutionCookie);
  assert.ok((await historicalAttendance.json()).attendance[0].students.some((record) => record.id === student.id));
  const expiredZoneEventId = randomUUID();
  const retainedZoneEventId = randomUUID();
  const ninetyOneDaysAgo = Date.now() - 91 * 24 * 60 * 60 * 1000;
  const eightyNineDaysAgo = Date.now() - 89 * 24 * 60 * 60 * 1000;
  for (const [id, sourceEventId, occurredAt] of [
    [expiredZoneEventId, "expired-retention-test", ninetyOneDaysAgo],
    [retainedZoneEventId, "retained-retention-test", eightyNineDaysAgo]
  ]) {
    database.prepare(`
      INSERT INTO zone_events (id, institution_id, student_id, zone_id, source_event_id, event_type, occurred_at)
      VALUES (?, ?, ?, ?, ?, 'ENTER', ?)
    `).run(id, institutionId, student.id, gate.id, sourceEventId, occurredAt);
  }
  const scheduledRun = await server.runScheduledJobs();
  assert.equal(scheduledRun.locationEventsDeleted, 1);
  assert.equal(database.prepare("SELECT COUNT(*) AS count FROM zone_events WHERE id = ?").get(expiredZoneEventId).count, 0);
  assert.equal(database.prepare("SELECT COUNT(*) AS count FROM zone_events WHERE id = ?").get(retainedZoneEventId).count, 1);
  const archivedTagEvent = await zoneEvent(student.bleTagId, "archived-student-event", gate.id, "ENTER", Date.now());
  assert.equal(archivedTagEvent.status, 404);
  const archivedParentChildren = await request("/api/parent/children", "GET", undefined, parentCookie);
  assert.deepEqual((await archivedParentChildren.json()).children, []);
  await processFeeReminders(database, { now: Date.now(), environment: {} });
  assert.equal(database.prepare("SELECT COUNT(*) AS count FROM fee_cycles WHERE student_id = ?").get(student.id).count, retainedBeforeArchive.fees);

  const restoreResponse = await request(`/api/institution/students/${student.id}/restore`, "POST", {}, institutionCookie);
  assert.equal(restoreResponse.status, 200);
  const restoredRecord = (await (await request(
    `/api/institution/students?classId=${schoolClass.id}&sectionId=${section.id}`,
    "GET",
    undefined,
    institutionCookie
  )).json()).students.find((record) => record.id === student.id);
  assert.equal(restoredRecord.archivedAt, null);
  assert.equal(database.prepare("SELECT COUNT(*) AS count FROM student_enrollments WHERE student_id = ?").get(student.id).count, 2);
  assert.equal(database.prepare("SELECT COUNT(*) AS count FROM student_enrollments WHERE student_id = ? AND ended_at IS NULL").get(student.id).count, 1);
  const restoredParentChildren = await request("/api/parent/children", "GET", undefined, parentCookie);
  assert.ok((await restoredParentChildren.json()).children.some((child) => child.id === student.id));
});

test("admissions accept public and staff applications, enforce transitions, and enroll atomically", async (t) => {
  const database = createDatabase(":memory:");
  const institutionId = randomUUID();
  const otherInstitutionId = randomUUID();
  const disabledInstitutionId = randomUUID();
  const staffId = randomUUID();
  const otherStaffId = randomUUID();
  const disabledStaffId = randomUUID();
  const password = "Admission-test-passphrase-2026!";
  const disabledFeatures = {
    hostelManagement: false,
    schoolOperations: false,
    feeManagement: false,
    parentPortal: false,
    locationMonitoring: false
  };
  database.prepare("INSERT INTO institutions (id, name, institution_type) VALUES (?, ?, 'school')")
    .run(institutionId, "Cedar Grove School");
  database.prepare("INSERT INTO institutions (id, name, institution_type) VALUES (?, ?, 'school')")
    .run(otherInstitutionId, "Other School");
  database.prepare("INSERT INTO institutions (id, name, institution_type, features_json) VALUES (?, ?, 'school', ?)")
    .run(disabledInstitutionId, "Admissions Disabled School", JSON.stringify(disabledFeatures));
  database.prepare("INSERT INTO users (id, email, password_hash, role, institution_id) VALUES (?, ?, ?, 'institution', ?)")
    .run(staffId, "admissions@cedargrove.test", await hashPassword(password), institutionId);
  database.prepare("INSERT INTO users (id, email, password_hash, role, institution_id) VALUES (?, ?, ?, 'institution', ?)")
    .run(otherStaffId, "admin@otherschool.test", await hashPassword(password), otherInstitutionId);
  database.prepare("INSERT INTO users (id, email, password_hash, role, institution_id) VALUES (?, ?, ?, 'institution', ?)")
    .run(disabledStaffId, "admin@disabledschool.test", await hashPassword(password), disabledInstitutionId);

  const server = createBackendServer({ database, recordKey: Buffer.alloc(32, 41), runBackgroundJobs: false });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  t.after(async () => {
    await new Promise((resolve) => server.close(resolve));
    await server.closeDatabase();
  });

  const baseUrl = `http://127.0.0.1:${server.address().port}`;
  const request = (route, method = "GET", body, cookie) => fetch(`${baseUrl}${route}`, {
    method,
    headers: {
      ...(body === undefined ? {} : { "Content-Type": "application/json" }),
      ...(cookie ? { Cookie: cookie } : {})
    },
    ...(body === undefined ? {} : { body: JSON.stringify(body) })
  });
  const staffLogin = await request("/api/auth/institution/login", "POST", {
    email: "admissions@cedargrove.test",
    password
  });
  assert.equal(staffLogin.status, 200);
  const staffCookie = staffLogin.headers.get("set-cookie").split(";")[0];
  const otherLogin = await request("/api/auth/institution/login", "POST", {
    email: "admin@otherschool.test",
    password
  });
  assert.equal(otherLogin.status, 200);
  const otherCookie = otherLogin.headers.get("set-cookie").split(";")[0];
  const disabledLogin = await request("/api/auth/institution/login", "POST", {
    email: "admin@disabledschool.test",
    password
  });
  assert.equal(disabledLogin.status, 200);
  const disabledCookie = disabledLogin.headers.get("set-cookie").split(";")[0];

  const unauthenticatedPilotGates = await request("/api/institution/pilot-readiness");
  assert.equal(unauthenticatedPilotGates.status, 401);
  const initialPilotGates = await request("/api/institution/pilot-readiness", "GET", undefined, staffCookie);
  assert.equal(initialPilotGates.status, 200);
  const initialPilotBody = await initialPilotGates.json();
  assert.equal(initialPilotBody.gates.length, 3);
  assert.ok(initialPilotBody.gates.every((gate) => gate.status === "pending"));
  assert.equal((await request("/api/institution/pilot-readiness", "GET", undefined, disabledCookie)).status, 403);

  const shortPilotNote = await request("/api/institution/pilot-readiness/ble-hardware", "PUT", {
    status: "verified",
    evidenceNote: "Done"
  }, staffCookie);
  assert.equal(shortPilotNote.status, 400);
  assert.equal((await request("/api/institution/pilot-readiness/unknown-gate", "PUT", {
    status: "verified",
    evidenceNote: "Pilot evidence reference reviewed."
  }, staffCookie)).status, 404);

  const bleEvidence = "2026-12-01: classroom entry, exit, and offline checks passed.";
  const verifiedBleGate = await request("/api/institution/pilot-readiness/ble-hardware", "PUT", {
    status: "verified",
    evidenceNote: bleEvidence
  }, staffCookie);
  assert.equal(verifiedBleGate.status, 200);
  const otherSchoolGates = await (await request(
    "/api/institution/pilot-readiness",
    "GET",
    undefined,
    otherCookie
  )).json();
  assert.ok(otherSchoolGates.gates.every((gate) => gate.status === "pending" && !gate.evidenceNote));

  const pendingBleGate = await request("/api/institution/pilot-readiness/ble-hardware", "PUT", {
    status: "pending",
    evidenceNote: "Repeat offline test after moving the reader."
  }, staffCookie);
  assert.equal(pendingBleGate.status, 200);
  const pilotHistoryResponse = await request(
    "/api/institution/pilot-readiness",
    "GET",
    undefined,
    staffCookie
  );
  const pilotHistory = await pilotHistoryResponse.json();
  const bleGate = pilotHistory.gates.find((gate) => gate.key === "ble-hardware");
  assert.equal(bleGate.status, "pending");
  assert.equal(bleGate.events.length, 2);
  assert.equal(bleGate.events[0].previousStatus, "verified");
  assert.equal(bleGate.events[1].actor, "admissions@cedargrove.test");

  const publicInfo = await request(`/api/public/admissions/${institutionId}`);
  assert.equal(publicInfo.status, 200);
  const publicInfoBody = await publicInfo.json();
  assert.equal(publicInfoBody.institutionName, "Cedar Grove School");
  assert.match(publicInfoBody.academicYear, /^20\d{2}-\d{2}$/);
  const publicPage = await request(`/apply.html?institutionId=${institutionId}`);
  assert.equal(publicPage.status, 200);
  const publicScript = await request("/assets/admission-application.js");
  assert.equal(publicScript.status, 200);
  assert.match(publicScript.headers.get("content-type"), /javascript/);
  const protectedPage = await fetch(`${baseUrl}/institution-admissions.html`, { redirect: "manual" });
  assert.equal(protectedPage.status, 302);
  assert.equal(protectedPage.headers.get("location"), "/institution-login.html");

  const applicationFields = {
    studentName: "Anika Rao",
    dateOfBirth: "2018-06-11",
    requestedClass: "Grade 3",
    academicYear: "2026-27",
    previousSchool: "Little Oaks",
    guardianName: "Meera Rao",
    guardianMobile: "+91 90000 00001",
    guardianEmail: "MEERA@example.test",
    applicationNote: "Please call after 4 PM."
  };
  const invalidPublicApplication = await request(`/api/public/admissions/${institutionId}`, "POST", {
    ...applicationFields,
    guardianMobile: "not-a-phone"
  });
  assert.equal(invalidPublicApplication.status, 400);
  const publicSubmission = await request(`/api/public/admissions/${institutionId}`, "POST", applicationFields);
  assert.equal(publicSubmission.status, 201);
  const publicApplication = (await publicSubmission.json()).application;
  assert.match(publicApplication.referenceNumber, /^ADM-[A-F0-9]{8}$/);
  assert.equal(publicApplication.status, "submitted");
  const publicResubmissionOfMetadata = await request(`/api/public/admissions/${institutionId}`);
  assert.equal(Object.hasOwn(await publicResubmissionOfMetadata.json(), "applications"), false);

  const staffApplicationResponse = await request("/api/institution/admissions", "POST", {
    ...applicationFields,
    studentName: "Rohan Rao",
    guardianMobile: "+91 90000 00002",
    guardianEmail: "",
    applicationNote: ""
  }, staffCookie);
  assert.equal(staffApplicationResponse.status, 201);
  const staffApplication = (await staffApplicationResponse.json()).application;
  assert.equal(staffApplication.applicationSource, "staff");

  const registerResponse = await request("/api/institution/admissions", "GET", undefined, staffCookie);
  assert.equal(registerResponse.status, 200);
  const register = await registerResponse.json();
  assert.equal(register.applications.length, 2);
  const publicRecord = register.applications.find((application) => application.referenceNumber === publicApplication.referenceNumber);
  assert.ok(publicRecord);
  const otherRegister = await request("/api/institution/admissions", "GET", undefined, otherCookie);
  assert.equal(otherRegister.status, 200);
  assert.deepEqual((await otherRegister.json()).applications, []);
  assert.equal((await request("/api/public/admissions/not-a-valid-id")).status, 404);
  assert.equal((await request(`/api/public/admissions/${disabledInstitutionId}`)).status, 404);
  assert.equal((await request("/api/institution/admissions", "GET", undefined, disabledCookie)).status, 403);

  const invalidTransition = await request(`/api/institution/admissions/${publicRecord.id}`, "PATCH", {
    status: "accepted",
    reviewNote: "Accepted without an offer."
  }, staffCookie);
  assert.equal(invalidTransition.status, 409);
  for (const [status, reviewNote] of [
    ["under_review", "Eligibility documents reviewed."],
    ["offered", "Offer shared with family."],
    ["accepted", "Family accepted the offer."]
  ]) {
    const update = await request(`/api/institution/admissions/${publicRecord.id}`, "PATCH", {
      status,
      reviewNote
    }, staffCookie);
    assert.equal(update.status, 200);
    assert.equal((await update.json()).application.status, status);
  }

  const classResponse = await request("/api/institution/classes", "POST", { name: "Grade 3" }, staffCookie);
  assert.equal(classResponse.status, 201);
  const schoolClass = (await classResponse.json()).class;
  const section = { id: schoolClass.defaultSectionId };

  const invalidEnrollment = await request(`/api/institution/admissions/${publicRecord.id}/enroll`, "POST", {
    studentId: "ANIKA-001",
    classId: schoolClass.id,
    sectionId: randomUUID(),
    joiningDate: dateInTimeZone(Date.now(), "Asia/Kolkata"),
    monthlyFee: "0"
  }, staffCookie);
  assert.equal(invalidEnrollment.status, 400);
  assert.equal(database.prepare("SELECT COUNT(*) AS count FROM students WHERE institution_id = ?").get(institutionId).count, 0);

  const enrollmentResponse = await request(`/api/institution/admissions/${publicRecord.id}/enroll`, "POST", {
    studentId: "ANIKA-001",
    classId: schoolClass.id,
    sectionId: section.id,
    joiningDate: dateInTimeZone(Date.now(), "Asia/Kolkata"),
    monthlyFee: "125.50"
  }, staffCookie);
  assert.equal(enrollmentResponse.status, 201);
  const enrolled = await enrollmentResponse.json();
  assert.equal(enrolled.student.name, "Anika Rao");
  assert.equal(enrolled.student.parentName, "Meera Rao");
  assert.equal(enrolled.student.classId, schoolClass.id);
  assert.equal(enrolled.student.monthlyFeePaise, 12550);
  assert.equal(enrolled.application.status, "enrolled");
  const duplicateEnrollment = await request(`/api/institution/admissions/${publicRecord.id}/enroll`, "POST", {
    studentId: "ANIKA-001",
    classId: schoolClass.id,
    sectionId: section.id,
    joiningDate: dateInTimeZone(Date.now(), "Asia/Kolkata"),
    monthlyFee: "0"
  }, staffCookie);
  assert.equal(duplicateEnrollment.status, 409);
  const linkedParent = await request("/api/parent/verify", "POST", {
    studentName: "Anika Rao",
    studentId: "ANIKA-001",
    parentMobile: "+91 90000 00001"
  });
  assert.equal(linkedParent.status, 200);
  assert.equal((await request("/api/institution/admissions", "GET", undefined, otherCookie)).status, 200);
});

test("reopening the database preserves named sections and enrollment history", (t) => {
  const temporaryDirectory = mkdtempSync(path.join(tmpdir(), "campuskavach-sections-"));
  const databasePath = path.join(temporaryDirectory, "sections.sqlite");
  let database = createDatabase(databasePath);
  const institutionId = randomUUID();
  const classId = randomUUID();
  const groupId = randomUUID();
  const sectionId = randomUUID();
  const studentId = randomUUID();
  database.prepare("INSERT INTO institutions (id, name, is_active) VALUES (?, ?, 1)")
    .run(institutionId, "Section Migration School");
  database.prepare("INSERT INTO classes (id, institution_id, name) VALUES (?, ?, ?)")
    .run(classId, institutionId, "Grade 6");
  database.prepare("INSERT INTO sections (id, institution_id, class_id, name, is_class_group) VALUES (?, ?, ?, ?, 1)")
    .run(groupId, institutionId, classId, `__class_group__${groupId}`);
  database.prepare("INSERT INTO sections (id, institution_id, class_id, name) VALUES (?, ?, ?, ?)")
    .run(sectionId, institutionId, classId, "Blue");
  database.prepare(`
    INSERT INTO students (id, institution_id, student_id, class_id, section_id, name)
    VALUES (?, ?, ?, ?, ?, ?)
  `).run(studentId, institutionId, "MIGRATION-001", classId, sectionId, "Section Student");
  database.prepare(`
    INSERT INTO student_enrollments (id, institution_id, student_id, class_id, section_id, started_at)
    VALUES (?, ?, ?, ?, ?, ?)
  `).run(randomUUID(), institutionId, studentId, classId, sectionId, Date.now());
  database.close();

  database = createDatabase(databasePath);
  t.after(() => {
    database.close();
    rmSync(temporaryDirectory, { recursive: true, force: true });
  });
  assert.equal(database.prepare("SELECT name FROM sections WHERE id = ?").get(groupId).name, "General");
  assert.equal(database.prepare("SELECT archived_at FROM sections WHERE id = ?").get(sectionId).archived_at, null);
  assert.equal(database.prepare("SELECT section_id FROM students WHERE id = ?").get(studentId).section_id, sectionId);
  assert.equal(database.prepare("SELECT COUNT(*) AS count FROM student_enrollments WHERE student_id = ?").get(studentId).count, 1);
});

test("school setup items can be edited and safely deleted", async (t) => {
  const database = createDatabase(":memory:");
  const institutionId = randomUUID();
  const staffId = randomUUID();
  const recordKey = Buffer.alloc(32, 37);
  const sentPushMessages = [];
  const pushEnvironment = {
    FIREBASE_PUSH_ENABLED: "true",
    FIREBASE_PROJECT_ID: "campuskavach-test",
    FIREBASE_VAPID_KEY: "public-vapid-key",
    FIREBASE_WEB_CONFIG: JSON.stringify({
      apiKey: "public-api-key",
      projectId: "campuskavach-test",
      messagingSenderId: "123456789",
      appId: "1:123456789:web:abcdef"
    }),
    FIREBASE_SERVICE_ACCOUNT_JSON: JSON.stringify({
      project_id: "campuskavach-test",
      client_email: "firebase-admin@campuskavach-test.iam.gserviceaccount.com",
      private_key: "test-key"
    })
  };
  database.prepare("INSERT INTO institutions (id, name, is_active) VALUES (?, ?, 1)")
    .run(institutionId, "Setup Management School");
  database.prepare("INSERT INTO users (id, email, password_hash, role, institution_id, email_verified) VALUES (?, ?, ?, 'institution', ?, 1)")
    .run(staffId, "staff@setup.test", await hashPassword("StrongPass!2026"), institutionId);
  database.prepare(`
    INSERT INTO institution_pilot_readiness (institution_id, gate_key, status, updated_at)
    VALUES (?, 'school-policy', 'verified', ?)
  `).run(institutionId, Date.now());

  const server = createBackendServer({
    database,
    recordKey,
    pushEnvironment,
    sendPushNotification: async (message) => { sentPushMessages.push(message); return {}; },
    runBackgroundJobs: false
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  t.after(async () => {
    await new Promise((resolve) => server.close(resolve));
    server.closeDatabase();
  });

  const baseUrl = `http://127.0.0.1:${server.address().port}`;
  const login = await fetch(`${baseUrl}/api/auth/institution/login`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ email: "staff@setup.test", password: "StrongPass!2026" })
  });
  assert.equal(login.status, 200);
  const cookie = login.headers.get("set-cookie").split(";")[0];
  const request = (url, method = "GET", body) => fetch(`${baseUrl}${url}`, {
    method,
    headers: {
      Cookie: cookie,
      ...(body === undefined ? {} : { "Content-Type": "application/json" })
    },
    ...(body === undefined ? {} : { body: JSON.stringify(body) })
  });

  const firstClassResponse = await request("/api/institution/classes", "POST", { name: "Grade 7" });
  const firstClass = (await firstClassResponse.json()).class;
  assert.equal(firstClassResponse.status, 201);
  const secondClassResponse = await request("/api/institution/classes", "POST", { name: "Grade 8" });
  const secondClass = (await secondClassResponse.json()).class;
  assert.equal(secondClassResponse.status, 201);
  const subjectClassResponse = await request("/api/institution/classes", "POST", { name: "Grade 10" });
  const subjectClass = (await subjectClassResponse.json()).class;
  assert.equal(subjectClassResponse.status, 201);
  const duplicateClassName = await request(`/api/institution/classes/${firstClass.id}`, "PATCH", { name: "Grade 8" });
  assert.equal(duplicateClassName.status, 409);
  const renameClass = await request(`/api/institution/classes/${firstClass.id}`, "PATCH", { name: "Grade 9" });
  assert.equal(renameClass.status, 200);

  const sectionA = { id: firstClass.defaultSectionId };
  const sectionB = { id: subjectClass.defaultSectionId };
  const namedSectionResponse = await request(`/api/institution/classes/${firstClass.id}/sections`, "POST", { name: "Blue" });
  assert.equal(namedSectionResponse.status, 201);
  const namedSection = (await namedSectionResponse.json()).section;
  assert.equal((await request(`/api/institution/classes/${firstClass.id}/sections/${namedSection.id}`, "PATCH", { name: "Green" })).status, 200);
  assert.equal((await request(`/api/institution/classes/${firstClass.id}/sections/${sectionA.id}`, "DELETE")).status, 409);
  const temporarySectionResponse = await request(`/api/institution/classes/${firstClass.id}/sections`, "POST", { name: "Temporary" });
  const temporarySection = (await temporarySectionResponse.json()).section;
  assert.equal(temporarySectionResponse.status, 201);
  assert.equal((await request(`/api/institution/classes/${firstClass.id}/sections/${temporarySection.id}`, "DELETE")).status, 200);
  const updatedClasses = (await (await request("/api/institution/classes")).json()).classes;
  const updatedClass = updatedClasses.find((entry) => entry.id === firstClass.id);
  assert.equal(updatedClass.defaultSectionId, sectionA.id);
  assert.deepEqual(updatedClass.sections.map((section) => section.name), ["General", "Green"]);

  const firstTeacherResponse = await request("/api/institution/teachers", "POST", {
    name: "Avery Patel",
    email: "avery@setup.test"
  });
  const firstTeacherBody = await firstTeacherResponse.json();
  const firstTeacher = firstTeacherBody.teacher;
  assert.equal(firstTeacherResponse.status, 201);
  assert.ok(firstTeacherBody.setupToken);
  const secondTeacherResponse = await request("/api/institution/teachers", "POST", {
    name: "Jordan Lee",
    email: "jordan@setup.test"
  });
  const secondTeacher = (await secondTeacherResponse.json()).teacher;
  assert.equal(secondTeacherResponse.status, 201);
  assert.equal((await request("/api/institution/teachers", "POST", {
    name: "avery patel",
    email: "duplicate@setup.test"
  })).status, 409);

  const teacherSetupResponse = await request("/api/auth/teacher/setup", "POST", {
    token: firstTeacherBody.setupToken,
    password: "TeacherPass!2026"
  });
  assert.equal(teacherSetupResponse.status, 200);
  let teacherCookie = teacherSetupResponse.headers.getSetCookie()
    .find((value) => value.startsWith("ck_teacher_session=")).split(";")[0];
  const teacherRequest = (url, method = "GET", body) => fetch(`${baseUrl}${url}`, {
    method,
    headers: {
      Cookie: teacherCookie,
      ...(body === undefined ? {} : { "Content-Type": "application/json" })
    },
    ...(body === undefined ? {} : { body: JSON.stringify(body) })
  });
  assert.equal((await request("/api/auth/teacher/setup", "POST", {
    token: firstTeacherBody.setupToken,
    password: "TeacherPass!2026"
  })).status, 400);
  assert.equal((await fetch(`${baseUrl}/api/auth/teacher/login`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ email: firstTeacher.email, password: "WrongPass!2026" })
  })).status, 401);
  const teacherLoginResponse = await fetch(`${baseUrl}/api/auth/teacher/login`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ email: firstTeacher.email, password: "TeacherPass!2026" })
  });
  assert.equal(teacherLoginResponse.status, 200);
  teacherCookie = teacherLoginResponse.headers.getSetCookie()
    .find((value) => value.startsWith("ck_teacher_session=")).split(";")[0];
  assert.equal((await request(`/api/institution/classes/${firstClass.id}/class-teacher`, "PUT", {
    teacherId: firstTeacher.id
  })).status, 200);
  const directClassTeacher = await request(`/api/institution/classes/${secondClass.id}/class-teacher`, "PUT", {
    teacherId: secondTeacher.id
  });
  assert.equal(directClassTeacher.status, 200);
  const directClassResponse = await request("/api/institution/classes");
  const directClass = (await directClassResponse.json()).classes.find((entry) => entry.id === secondClass.id);
  assert.equal(directClass.classTeacherId, secondTeacher.id);
  assert.equal(directClass.classTeacherName, secondTeacher.name);

  const otherInstitutionId = randomUUID();
  const otherTeacherId = randomUUID();
  database.prepare("INSERT INTO institutions (id, name, is_active) VALUES (?, ?, 1)")
    .run(otherInstitutionId, "Other School");
  database.prepare("INSERT INTO institution_teachers (id, institution_id, name) VALUES (?, ?, ?)")
    .run(otherTeacherId, otherInstitutionId, "Outside Teacher");
  assert.equal((await request(`/api/institution/classes/${secondClass.id}/class-teacher`, "PUT", {
    teacherId: otherTeacherId
  })).status, 404);
  assert.equal((await request(`/api/institution/sections/${sectionB.id}/class-teacher`, "PUT", {
    teacherId: otherTeacherId
  })).status, 404);
  assert.equal((await request(`/api/institution/classes/${firstClass.id}/class-teacher`, "PUT", {
    teacherId: null
  })).status, 200);
  const clearedClass = (await (await request("/api/institution/classes")).json()).classes
    .find((entry) => entry.id === firstClass.id);
  assert.equal(clearedClass.classTeacherId, null);
  assert.equal((await request(`/api/institution/classes/${firstClass.id}/class-teacher`, "PUT", {
    teacherId: firstTeacher.id
  })).status, 200);

  const otherClassId = randomUUID();
  const otherSectionId = randomUUID();
  database.prepare("INSERT INTO classes (id, institution_id, name) VALUES (?, ?, ?)")
    .run(otherClassId, otherInstitutionId, "Other Grade");
  database.prepare("INSERT INTO sections (id, institution_id, class_id, name) VALUES (?, ?, ?, ?)")
    .run(otherSectionId, otherInstitutionId, otherClassId, "A");
  const renameTeacher = await request(`/api/institution/teachers/${firstTeacher.id}`, "PATCH", { name: "Avery P." });
  assert.equal(renameTeacher.status, 200);
  const assignedClasses = await (await request("/api/institution/classes")).json();
  const assignedClass = assignedClasses.classes.find((entry) => entry.id === firstClass.id);
  assert.equal(assignedClass.sections.find((section) => section.id === sectionA.id).classTeacherName, "Avery P.");
  assert.equal(assignedClasses.classes.find((entry) => entry.id === secondClass.id).classTeacherId, secondTeacher.id);
  const legacyTeacherId = randomUUID();
  database.prepare("INSERT INTO institution_teachers (id, institution_id, name) VALUES (?, ?, ?)")
    .run(legacyTeacherId, institutionId, "Legacy Teacher");
  const teacherList = await (await request("/api/institution/teachers")).json();
  assert.equal(teacherList.teachers.find((teacher) => teacher.id === firstTeacher.id).assignedSectionCount, 1);
  assert.equal(teacherList.teachers.find((teacher) => teacher.id === firstTeacher.id).assignedClassCount, 1);
  assert.equal(teacherList.teachers.find((teacher) => teacher.id === secondTeacher.id).assignedSectionCount, 1);
  assert.equal(teacherList.teachers.find((teacher) => teacher.id === legacyTeacherId).email, null);

  assert.equal((await request(`/api/institution/classes/${firstClass.id}/class-teacher`, "PUT", {
    teacherId: null
  })).status, 200);
  assert.equal((await request(`/api/institution/classes/${firstClass.id}/class-teacher`, "PUT", {
    teacherId: firstTeacher.id
  })).status, 200);

  const studentResponse = await request("/api/institution/students", "POST", {
    studentId: "SETUP-001",
    name: "Setup Student",
    classId: firstClass.id,
    sectionId: sectionA.id,
    parentName: "Setup Guardian",
    parentPhone: "+1 555 010 0100",
    joiningDate: addMonthsClamped(dateInTimeZone(), -1),
    monthlyFee: "100"
  });
  assert.equal(studentResponse.status, 201);
  const student = (await studentResponse.json()).student;
  const sectionStudentResponse = await request("/api/institution/students", "POST", {
    studentId: "SETUP-002",
    name: "Section Student",
    classId: firstClass.id,
    sectionId: namedSection.id,
    parentName: "Section Guardian",
    parentPhone: "+1 555 010 0101",
    joiningDate: dateInTimeZone(),
    monthlyFee: "0"
  });
  assert.equal(sectionStudentResponse.status, 201);
  const sectionStudents = await request(`/api/institution/students?classId=${firstClass.id}&sectionId=${namedSection.id}`);
  assert.deepEqual((await sectionStudents.json()).students.map((item) => item.studentId), ["SETUP-002"]);
  const sectionList = (await (await request("/api/institution/classes")).json()).classes
    .find((entry) => entry.id === firstClass.id).sections;
  assert.equal(sectionList.find((item) => item.id === namedSection.id).name, "Green");
  assert.equal(sectionList.find((item) => item.id === namedSection.id).studentCount, 1);
  assert.equal((await request("/api/institution/students", "POST", {
    studentId: "SETUP-003",
    name: "Wrong Section Student",
    classId: secondClass.id,
    sectionId: namedSection.id,
    monthlyFee: "0"
  })).status, 400);
  const teacherMe = await (await teacherRequest("/api/teacher/me")).json();
  assert.equal(teacherMe.teacher.id, firstTeacher.id);
  assert.equal(teacherMe.sections.length, 1);
  assert.equal(teacherMe.sections[0].sectionId, sectionA.id);
  const teacherRoster = await (await teacherRequest(`/api/teacher/sections/${sectionA.id}/students`)).json();
  assert.equal(teacherRoster.students.length, 1);
  assert.equal(teacherRoster.students[0].id, student.id);
  assert.equal((await teacherRequest(`/api/teacher/sections/${sectionB.id}/students`)).status, 404);

  const attendanceDate = dateInTimeZone();
  const attendance = await teacherRequest(`/api/teacher/sections/${sectionA.id}/attendance?date=${attendanceDate}`);
  assert.equal(attendance.status, 200);
  assert.equal((await attendance.json()).students[0].status, null);
  const savedAttendance = await teacherRequest(`/api/teacher/sections/${sectionA.id}/attendance`, "PUT", {
    date: attendanceDate,
    records: [{ studentId: student.id, status: "present", note: "On time" }]
  });
  assert.equal(savedAttendance.status, 200);
  const reloadedAttendance = await teacherRequest(`/api/teacher/sections/${sectionA.id}/attendance?date=${attendanceDate}`);
  const savedAttendanceData = await reloadedAttendance.json();
  assert.equal(savedAttendanceData.students[0].status, "present");
  assert.equal(savedAttendanceData.audit.length, 1);
  assert.equal(savedAttendanceData.audit[0].previousStatus, null);
  assert.equal(savedAttendanceData.audit[0].newStatus, "present");
  const updatedAttendance = await teacherRequest(`/api/teacher/sections/${sectionA.id}/attendance`, "PUT", {
    date: attendanceDate,
    records: [{ studentId: student.id, status: "present", note: "Confirmed from class register" }]
  });
  assert.equal(updatedAttendance.status, 200);
  const attendanceHistory = await teacherRequest(`/api/teacher/sections/${sectionA.id}/attendance?date=${attendanceDate}`);
  const attendanceHistoryData = await attendanceHistory.json();
  assert.equal(attendanceHistoryData.audit.length, 2);
  assert.equal(attendanceHistoryData.audit[0].previousNote, "On time");
  assert.equal(attendanceHistoryData.audit[0].newNote, "Confirmed from class register");
  assert.equal((await teacherRequest(`/api/teacher/sections/${sectionA.id}/attendance`, "PUT", {
    date: attendanceDate,
    records: [{ studentId: student.id, status: "missing" }]
  })).status, 400);

  const progressResponse = await teacherRequest(`/api/teacher/sections/${sectionA.id}/progress`, "POST", {
    studentId: student.id,
    subject: "Mathematics",
    assessment: "Unit test",
    assessmentDate: attendanceDate,
    score: 18,
    maximumScore: 20,
    observation: "Strong understanding of the topic."
  });
  assert.equal(progressResponse.status, 201);
  assert.equal((await (await teacherRequest(`/api/teacher/sections/${sectionA.id}/progress`)).json()).records.length, 1);
  assert.equal((await teacherRequest(`/api/teacher/sections/${sectionA.id}/progress`, "POST", {
    studentId: student.id,
    subject: "Mathematics",
    assessment: "Invalid score",
    assessmentDate: attendanceDate,
    score: 21,
    maximumScore: 20,
    observation: "This score exceeds the maximum."
  })).status, 400);

  const rankStudents = [];
  for (let index = 0; index < 4; index += 1) {
    const rankStudentResponse = await request("/api/institution/students", "POST", {
      studentId: `RANK-${index + 1}`,
      name: `Rank Student ${index + 1}`,
      classId: firstClass.id,
      sectionId: sectionA.id,
      parentName: `Guardian ${index + 1}`,
      parentPhone: `+1 555 010 01${String(index + 1).padStart(2, "0")}`,
      joiningDate: attendanceDate,
      monthlyFee: "0"
    });
    assert.equal(rankStudentResponse.status, 201);
    rankStudents.push((await rankStudentResponse.json()).student);
  }
  for (const [index, subject] of ["Mathematics", "Science"].entries()) {
    const periodResponse = await request("/api/institution/timetable", "POST", {
      sectionId: sectionA.id,
      subject,
      dayOfWeek: 2,
      startsAt: index === 0 ? "08:00" : "09:00",
      endsAt: index === 0 ? "08:45" : "09:45"
    });
    assert.equal(periodResponse.status, 201);
  }
  const termMarksPath = `/api/teacher/sections/${sectionA.id}/term-marks`;
  assert.equal((await teacherRequest(`/api/teacher/sections/${sectionB.id}/term-marks`)).status, 404);
  const markSetup = await (await teacherRequest(termMarksPath)).json();
  assert.deepEqual(markSetup.expectedSubjects, ["Mathematics", "Science"]);
  for (const [index, subject] of ["Art", "History"].entries()) {
    const periodResponse = await request("/api/institution/timetable", "POST", {
      sectionId: sectionB.id,
      subject,
      dayOfWeek: 3,
      startsAt: index === 0 ? "10:00" : "11:00",
      endsAt: index === 0 ? "10:45" : "11:45"
    });
    assert.equal(periodResponse.status, 201);
  }
  const subjectAssignmentResponse = await request(`/api/institution/sections/${sectionB.id}/subject-teachers`, "PUT", {
    subject: "Art",
    teacherId: firstTeacher.id
  });
  assert.equal(subjectAssignmentResponse.status, 200);
  assert.equal((await teacherRequest(`/api/teacher/sections/${sectionB.id}/students`)).status, 200);
  const teacherProfile = await (await teacherRequest("/api/teacher/me")).json();
  const subjectTeacherSection = teacherProfile.sections.find((entry) => entry.sectionId === sectionB.id);
  assert.equal(subjectTeacherSection.isClassTeacher, false);
  assert.deepEqual(subjectTeacherSection.assignedSubjects, ["Art"]);
  const sectionBStudentResponse = await request("/api/institution/students", "POST", {
    studentId: "SUBJECT-001",
    name: "Subject Teacher Student",
    classId: subjectClass.id,
    sectionId: sectionB.id,
    parentName: "Guardian B",
    parentPhone: "+1 555 010 0200",
    joiningDate: attendanceDate,
    monthlyFee: "0"
  });
  assert.equal(sectionBStudentResponse.status, 201);
  const sectionBStudent = (await sectionBStudentResponse.json()).student;
  const subjectTermPath = `/api/teacher/sections/${sectionB.id}/term-marks`;
  const subjectTermBase = { term: "Subject Term", maximumScore: 100, passMark: 40 };
  assert.equal((await teacherRequest(subjectTermPath, "POST", {
    ...subjectTermBase,
    subject: "History",
    records: [{ studentId: sectionBStudent.id, score: 75 }]
  })).status, 403);
  assert.equal((await teacherRequest(subjectTermPath, "POST", {
    ...subjectTermBase,
    subject: "Art",
    records: [{ studentId: sectionBStudent.id, score: 75 }]
  })).status, 200);
  const classAssignments = await (await request("/api/institution/classes")).json();
  assert.equal(classAssignments.classes.find((entry) => entry.id === subjectClass.id)
    .sections.find((section) => section.id === sectionB.id)
    .subjectTeacherAssignments[0].teacherId, firstTeacher.id);
  const institutionTeacherRoster = await (await request("/api/institution/teachers")).json();
  assert.equal(institutionTeacherRoster.teachers.find((entry) => entry.id === firstTeacher.id).assignedSubjectCount, 1);
  const studentMarkInputs = [student, ...rankStudents];
  const mathematicsScores = [90, 80, 80, 70, 30];
  const scienceScores = [90, 100, 80, 70, 60];
  const subjectMarks = (scores) => studentMarkInputs.map((entry, index) => ({
    studentId: entry.id,
    score: scores[index]
  }));
  const termMarksBase = {
    term: "Term 1",
    maximumScore: 100,
    passMark: 40
  };
  assert.equal((await teacherRequest(termMarksPath, "POST", {
    ...termMarksBase,
    subject: "Mathematics",
    passMark: 101,
    records: subjectMarks(mathematicsScores)
  })).status, 400);
  assert.equal((await teacherRequest(termMarksPath, "POST", {
    ...termMarksBase,
    subject: "Mathematics",
    records: subjectMarks(mathematicsScores).slice(1)
  })).status, 409);
  const mathematicsSave = await teacherRequest(termMarksPath, "POST", {
    ...termMarksBase,
    subject: "Mathematics",
    records: subjectMarks(mathematicsScores)
  });
  assert.equal(mathematicsSave.status, 200);
  const incompleteTerm = await (await teacherRequest(`${termMarksPath}?term=Term%201`)).json();
  assert.equal(incompleteTerm.gradebook.allSubjectsComplete, false);
  assert.equal(incompleteTerm.gradebook.completedSubjectCount, 1);
  assert.ok(incompleteTerm.gradebook.students.every((entry) => entry.rank === null && entry.totalScore === null));
  const scienceSave = await teacherRequest(termMarksPath, "POST", {
    ...termMarksBase,
    term: "term 1",
    subject: "Science",
    records: subjectMarks(scienceScores)
  });
  assert.equal(scienceSave.status, 200);
  const completedTerm = await (await teacherRequest(`${termMarksPath}?term=TERM%201`)).json();
  assert.equal(completedTerm.gradebook.allSubjectsComplete, true);
  assert.deepEqual(completedTerm.gradebook.students.map((entry) => entry.rank), [1, 1, 2, 3, null]);
  assert.deepEqual(completedTerm.gradebook.students.map((entry) => entry.status), ["passed", "passed", "passed", "passed", "failed"]);
  assert.equal(completedTerm.gradebook.students[0].totalScore, 180);
  assert.equal(completedTerm.gradebook.students[0].maximumScore, 200);
  assert.equal(completedTerm.gradebook.students[0].percentage, 90);
  assert.equal(completedTerm.gradebook.students[4].subjectMarks[0].score, 30);

  const principalReviewPath = `/api/institution/sections/${sectionA.id}/term-marks`;
  const initialReview = await (await request(`${principalReviewPath}?term=Term%201`)).json();
  assert.equal(initialReview.gradebook.termStatus.status, "draft");
  assert.equal(initialReview.audit.length, 10);
  assert.ok(initialReview.audit.some((event) => event.action === "mark_saved" && event.newData.status === "scored"));
  const lockTermResponse = await request(`${principalReviewPath}/status`, "POST", {
    term: "Term 1",
    action: "lock"
  });
  assert.equal(lockTermResponse.status, 200);
  assert.equal((await lockTermResponse.json()).gradebook.termStatus.status, "locked");
  assert.equal((await teacherRequest(termMarksPath, "POST", {
    ...termMarksBase,
    subject: "Mathematics",
    records: subjectMarks(mathematicsScores)
  })).status, 409);
  assert.equal((await request(`${principalReviewPath}/status`, "POST", {
    term: "Term 1",
    action: "unlock",
    reason: "no"
  })).status, 400);
  const unlockTermResponse = await request(`${principalReviewPath}/status`, "POST", {
    term: "Term 1",
    action: "unlock",
    reason: "Correct a mark after the principal review."
  });
  assert.equal(unlockTermResponse.status, 200);
  assert.equal((await unlockTermResponse.json()).gradebook.termStatus.status, "draft");
  const reopenedReview = await (await request(`${principalReviewPath}?term=Term%201`)).json();
  assert.ok(reopenedReview.audit.some((event) => event.action === "term_locked"));
  assert.ok(reopenedReview.audit.some((event) => event.action === "term_unlocked"
    && event.reason === "Correct a mark after the principal review."));

  const termTwoMathRecords = studentMarkInputs.map((entry, index) => (
    index === 0
      ? { studentId: entry.id, status: "absent" }
      : { studentId: entry.id, status: "scored", score: [0, 95, 80, 70, 60][index] }
  ));
  const termTwoScienceRecords = studentMarkInputs.map((entry, index) => (
    index === 1
      ? { studentId: entry.id, status: "exempt", remark: "Approved accommodation" }
      : { studentId: entry.id, status: "scored", score: [90, 0, 90, 70, 80][index] }
  ));
  assert.equal((await teacherRequest(termMarksPath, "POST", {
    ...termMarksBase,
    term: "Term 2",
    subject: "Mathematics",
    records: termTwoMathRecords
  })).status, 200);
  assert.equal((await teacherRequest(termMarksPath, "POST", {
    ...termMarksBase,
    term: "Term 2",
    subject: "Science",
    records: termTwoScienceRecords
  })).status, 200);
  const termTwoResults = (await (await teacherRequest(`${termMarksPath}?term=Term%202`)).json()).gradebook;
  assert.equal(termTwoResults.allSubjectsComplete, true);
  const termTwoByStudent = new Map(termTwoResults.students.map((entry) => [entry.studentId, entry]));
  const absentStudentResult = termTwoByStudent.get(student.id);
  assert.equal(absentStudentResult.status, "failed");
  assert.equal(absentStudentResult.subjectMarks[0].score, 0);
  assert.equal(absentStudentResult.subjectMarks[0].remark, "Absent");
  const exemptStudentResult = termTwoByStudent.get(rankStudents[0].id);
  assert.equal(exemptStudentResult.status, "exempt");
  assert.equal(exemptStudentResult.totalScore, 95);
  assert.equal(exemptStudentResult.maximumScore, 100);
  assert.equal(exemptStudentResult.percentage, 95);
  assert.equal(exemptStudentResult.rank, null);
  assert.deepEqual(
    rankStudents.slice(1).map((entry) => termTwoByStudent.get(entry.id).rank),
    [1, 2, 2]
  );

  const classOverviewResponse = await request("/api/institution/class-overview");
  assert.equal(classOverviewResponse.status, 200);
  const classOverview = await classOverviewResponse.json();
  const sectionOverview = classOverview.sections.find((section) => section.sectionId === sectionA.id);
  assert.equal(sectionOverview.studentCount, 5);
  assert.equal(sectionOverview.attendance.marked, 1);
  assert.equal(sectionOverview.attendance.present, 1);
  assert.equal(sectionOverview.fees.outstandingDues, 1);
  assert.equal(sectionOverview.fees.pendingThisMonth, 1);
  assert.equal(sectionOverview.fees.outstandingPaise, 10000);
  assert.equal(sectionOverview.marks.scoredStudents, 1);
  assert.equal(sectionOverview.marks.scoredAssessments, 1);
  assert.equal(sectionOverview.marks.averageScorePercent, 90);
  assert.equal(sectionOverview.termMarks.term, "Term 2");
  assert.equal(sectionOverview.termMarks.status, "draft");
  assert.equal(sectionOverview.termMarks.expectedSubjects, 2);
  assert.equal(sectionOverview.termMarks.completedSubjects, 2);
  assert.equal(sectionOverview.termMarks.allSubjectsComplete, true);

  const parentRecord = database.prepare("SELECT id FROM parent_records WHERE student_id = ? AND institution_id = ?")
    .get(student.id, institutionId);
  assert.ok(parentRecord);
  for (const [recipientType, recipientId, token] of [
    ["parent", parentRecord.id, "fictional-parent-push-token-123456"],
    ["staff", staffId, "fictional-staff-push-token-123456"]
  ]) {
    database.prepare(`
      INSERT INTO push_tokens
        (token_hash, institution_id, recipient_type, recipient_id, token_ciphertext, updated_at)
      VALUES (?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
    `).run(fingerprintPushToken(token, recordKey), institutionId, recipientType, recipientId,
      encryptPushToken(token, recordKey));
  }
  const announcementResponse = await teacherRequest(`/api/teacher/sections/${sectionA.id}/announcements`, "POST", {
    title: "Field trip reminder",
    message: "Please return the permission slip by Friday."
  });
  assert.equal(announcementResponse.status, 201);
  assert.equal(sentPushMessages.length, 2);
  assert.equal(sentPushMessages.every((message) => message.title === "New class announcement"), true);
  assert.equal(sentPushMessages.some((message) => message.body.includes(student.name)), false);
  assert.equal(database.prepare("SELECT COUNT(*) AS count FROM push_delivery_log").get().count, 2);
  assert.equal((await (await teacherRequest(`/api/teacher/sections/${sectionA.id}/announcements`)).json())
    .announcements.length, 1);
  const referralResponse = await teacherRequest("/api/teacher/referrals", "POST", {
    sectionId: sectionA.id,
    studentId: student.id,
    category: "academic",
    priority: "normal",
    details: "Please discuss additional reading support."
  });
  assert.equal(referralResponse.status, 201);
  const referral = (await referralResponse.json()).referral;
  const principalReferrals = await (await request("/api/institution/teacher-referrals")).json();
  assert.equal(principalReferrals.referrals.length, 1);
  assert.equal((await request(`/api/institution/teacher-referrals/${referral.id}`, "PATCH", {
    status: "resolved",
    resolutionNote: "Follow-up meeting scheduled."
  })).status, 200);
  assert.equal((await (await teacherRequest("/api/teacher/referrals")).json()).referrals[0].status, "resolved");

  const parentVerify = await fetch(`${baseUrl}/api/parent/verify`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      studentName: "Setup Student",
      studentId: "SETUP-001",
      parentMobile: "+1 555 010 0100"
    })
  });
  assert.equal(parentVerify.status, 200);
  const parentCookie = parentVerify.headers.getSetCookie()
    .find((value) => value.startsWith("ck_session=")).split(";")[0];
  const parentAnnouncements = await fetch(`${baseUrl}/api/parent/announcements`, {
    headers: { Cookie: parentCookie }
  });
  assert.equal(parentAnnouncements.status, 200);
  assert.equal((await parentAnnouncements.json()).announcements[0].title, "Field trip reminder");

  database.prepare("DELETE FROM timetable_periods WHERE section_id = ?").run(sectionA.id);
  const presenceZoneResponse = await request("/api/institution/zones", "POST", {
    name: "Live classroom",
    type: "classroom"
  });
  const presenceZone = (await presenceZoneResponse.json()).zone;
  assert.equal(presenceZoneResponse.status, 201);
  const schoolDate = dateInTimeZone();
  const presencePeriodResponse = await request("/api/institution/timetable", "POST", {
    sectionId: sectionA.id,
    subject: "Current lesson",
    dayOfWeek: new Date(`${schoolDate}T00:00:00Z`).getUTCDay(),
    startsAt: "00:00",
    endsAt: "23:59",
    zoneId: presenceZone.id
  });
  assert.equal(presencePeriodResponse.status, 201);
  for (const [index, detectedStudent] of [student, sectionBStudent].entries()) {
    database.prepare(`
      INSERT INTO zone_events (id, institution_id, student_id, zone_id, source_event_id, event_type, occurred_at)
      VALUES (?, ?, ?, ?, ?, 'ENTER', ?)
    `).run(randomUUID(), institutionId, detectedStudent.id, presenceZone.id, `live-class-${index}`, Date.now());
  }
  const initialPresenceResponse = await teacherRequest(`/api/teacher/sections/${sectionA.id}/classroom-presence`);
  assert.equal(initialPresenceResponse.status, 200);
  const initialPresence = await initialPresenceResponse.json();
  assert.equal(initialPresence.readerStatus.status, "unknown");
  assert.equal(initialPresence.students.find((record) => record.id === student.id).attendanceStatus, "unverified");
  database.prepare(`
    INSERT INTO zone_reader_heartbeats (id, institution_id, zone_id, gateway_id, last_seen_at)
    VALUES (?, ?, ?, ?, ?)
  `).run(randomUUID(), institutionId, presenceZone.id, "live-class-reader", Date.now());
  const livePresenceResponse = await teacherRequest(`/api/teacher/sections/${sectionA.id}/classroom-presence`);
  assert.equal(livePresenceResponse.status, 200);
  const livePresence = await livePresenceResponse.json();
  assert.equal(livePresence.period.subject, "Current lesson");
  assert.equal(livePresence.readerStatus.status, "online");
  assert.equal(livePresence.students.find((record) => record.id === student.id).status, "in_classroom");
  assert.equal(livePresence.students.find((record) => record.id === student.id).attendanceStatus, "present");
  const autoAttendance = await teacherRequest(`/api/teacher/sections/${sectionA.id}/attendance?date=${schoolDate}`);
  const autoAttendanceData = await autoAttendance.json();
  assert.equal(autoAttendanceData.students.find((record) => record.id === student.id).autoStatus, "present");
  assert.equal(autoAttendanceData.students.find((record) => record.id === rankStudents[0].id).autoStatus, "unverified");
  const missedAlert = livePresence.alerts.find((alert) => alert.type === "student_not_detected");
  assert.ok(missedAlert);
  assert.ok(livePresence.alerts.some((alert) => alert.type === "unexpected_student" && alert.studentId === sectionBStudent.studentId));
  assert.equal((await teacherRequest(
    `/api/teacher/sections/${sectionA.id}/classroom-alerts/${missedAlert.id}/acknowledge`,
    "POST",
    {}
  )).status, 200);
  const acknowledgedPresence = await (await teacherRequest(`/api/teacher/sections/${sectionA.id}/classroom-presence`)).json();
  assert.equal(acknowledgedPresence.alerts.find((alert) => alert.id === missedAlert.id).status, "acknowledged");
  const missingStudent = acknowledgedPresence.alerts.find((alert) => alert.id === missedAlert.id);
  const missingStudentRecord = acknowledgedPresence.students.find((record) => record.studentId === missingStudent.studentId);
  database.prepare(`
    INSERT INTO zone_events (id, institution_id, student_id, zone_id, source_event_id, event_type, occurred_at)
    VALUES (?, ?, ?, ?, ?, 'ENTER', ?)
  `).run(randomUUID(), institutionId, missingStudentRecord.id, presenceZone.id, "missed-student-arrived", Date.now());
  const resolvedPresence = await (await teacherRequest(`/api/teacher/sections/${sectionA.id}/classroom-presence`)).json();
  assert.equal(resolvedPresence.alerts.some((alert) => alert.id === missedAlert.id), false);
  database.prepare("UPDATE zone_reader_heartbeats SET last_seen_at = ? WHERE zone_id = ?")
    .run(Date.now() - 6 * 60 * 1000, presenceZone.id);
  const offlinePresence = await (await teacherRequest(`/api/teacher/sections/${sectionA.id}/classroom-presence`)).json();
  assert.equal(offlinePresence.readerStatus.status, "offline");
  assert.ok(offlinePresence.alerts.some((alert) => alert.type === "reader_offline"));
  assert.equal((await teacherRequest(`/api/teacher/sections/${sectionB.id}/classroom-presence`)).status, 404);

  const preSubmitRoster = await (await teacherRequest(`/api/teacher/sections/${sectionA.id}/attendance?date=${schoolDate}`)).json();
  assert.equal(preSubmitRoster.register.status, "draft");
  assert.equal((await teacherRequest(`/api/teacher/sections/${sectionA.id}/attendance/submit`, "POST", {
    date: schoolDate
  })).status, 409);
  const completeAttendanceRecords = preSubmitRoster.students.map((record) => ({
    studentId: record.id,
    status: record.id === student.id ? "present" : "absent",
    note: ""
  }));
  assert.equal((await teacherRequest(`/api/teacher/sections/${sectionA.id}/attendance`, "PUT", {
    date: schoolDate,
    records: completeAttendanceRecords
  })).status, 200);
  const submittedRegister = await teacherRequest(`/api/teacher/sections/${sectionA.id}/attendance/submit`, "POST", {
    date: schoolDate
  });
  assert.equal(submittedRegister.status, 200);
  assert.equal((await submittedRegister.json()).status, "submitted");
  assert.equal((await teacherRequest(`/api/teacher/sections/${sectionA.id}/attendance`, "PUT", {
    date: schoolDate,
    records: completeAttendanceRecords
  })).status, 409);
  const adminRegisterResponse = await request(
    `/api/institution/sections/${sectionA.id}/attendance?date=${schoolDate}`
  );
  assert.equal(adminRegisterResponse.status, 200);
  const adminRegister = await adminRegisterResponse.json();
  assert.equal(adminRegister.register.status, "submitted");
  assert.equal(adminRegister.students.length, 5);
  assert.equal(adminRegister.events[0].action, "submitted");
  assert.equal(adminRegister.events[0].actorName, "Avery P.");
  const pendingRegisters = await (await request(`/api/institution/attendance-registers?date=${schoolDate}`)).json();
  assert.equal(pendingRegisters.registers.length, 1);
  assert.equal(pendingRegisters.registers[0].sectionId, sectionA.id);
  assert.equal(pendingRegisters.registers[0].recordedCount, 5);
  assert.equal((await request(`/api/institution/sections/${otherSectionId}/attendance?date=${schoolDate}`)).status, 404);
  const lockRegister = await request(`/api/institution/sections/${sectionA.id}/attendance/status`, "POST", {
    date: schoolDate,
    action: "lock"
  });
  assert.equal(lockRegister.status, 200);
  assert.equal((await lockRegister.json()).status, "locked");
  assert.equal((await (await request(`/api/institution/attendance-registers?date=${schoolDate}`)).json()).registers.length, 0);
  assert.equal((await teacherRequest(`/api/teacher/sections/${sectionA.id}/attendance`, "PUT", {
    date: schoolDate,
    records: completeAttendanceRecords
  })).status, 409);
  assert.equal((await request(`/api/institution/sections/${sectionA.id}/attendance/status`, "POST", {
    date: schoolDate,
    action: "reopen",
    reason: ""
  })).status, 400);
  const reopenRegister = await request(`/api/institution/sections/${sectionA.id}/attendance/status`, "POST", {
    date: schoolDate,
    action: "reopen",
    reason: "Correct a missed student status"
  });
  assert.equal(reopenRegister.status, 200);
  assert.equal((await reopenRegister.json()).status, "draft");
  const reopenedRegister = await (await request(
    `/api/institution/sections/${sectionA.id}/attendance?date=${schoolDate}`
  )).json();
  assert.equal(reopenedRegister.events[0].action, "reopened");
  assert.equal(reopenedRegister.events[0].reason, "Correct a missed student status");

  const deleteTeacher = await request(`/api/institution/teachers/${firstTeacher.id}`, "DELETE");
  assert.equal(deleteTeacher.status, 200);
  const deletedTeacher = await deleteTeacher.json();
  assert.equal(deletedTeacher.unassignedSectionCount, 1);
  assert.equal(deletedTeacher.unassignedClassCount, 1);
  const afterTeacherDelete = await (await request("/api/institution/classes")).json();
  assert.equal(afterTeacherDelete.classes.find((entry) => entry.id === firstClass.id)
    .sections.find((section) => section.id === sectionA.id).classTeacherId, null);
  assert.equal(afterTeacherDelete.classes.find((entry) => entry.id === secondClass.id).classTeacherId, secondTeacher.id);
  assert.equal((await request(`/api/institution/classes/${firstClass.id}`, "DELETE")).status, 409);

  const zoneResponse = await request("/api/institution/zones", "POST", { name: "Room 101", type: "classroom" });
  const zone = (await zoneResponse.json()).zone;
  assert.equal(zoneResponse.status, 201);
  const renameZone = await request(`/api/institution/zones/${zone.id}`, "PATCH", { name: "Science Room", type: "classroom" });
  assert.equal(renameZone.status, 200);

  const periodResponse = await request("/api/institution/timetable", "POST", {
    sectionId: sectionA.id,
    subject: "Mathematics",
    teacherName: "",
    dayOfWeek: 1,
    startsAt: "09:00",
    endsAt: "10:00",
    zoneId: zone.id
  });
  const period = (await periodResponse.json()).period;
  assert.equal(periodResponse.status, 201);
  const updatePeriod = await request(`/api/institution/timetable/${period.id}`, "PATCH", {
    sectionId: sectionA.id,
    subject: "Advanced Mathematics",
    teacherName: "Teacher One",
    dayOfWeek: 1,
    startsAt: "09:15",
    endsAt: "10:15",
    zoneId: zone.id
  });
  assert.equal(updatePeriod.status, 200);
  const overlappingPeriodResponse = await request("/api/institution/timetable", "POST", {
    sectionId: sectionA.id,
    subject: "Science",
    dayOfWeek: 1,
    startsAt: "10:15",
    endsAt: "11:15"
  });
  const overlappingPeriod = (await overlappingPeriodResponse.json()).period;
  assert.equal(overlappingPeriodResponse.status, 201);
  const overlappingUpdate = await request(`/api/institution/timetable/${period.id}`, "PATCH", {
    sectionId: sectionA.id,
    subject: "Advanced Mathematics",
    teacherName: "Teacher One",
    dayOfWeek: 1,
    startsAt: "10:00",
    endsAt: "10:30",
    zoneId: zone.id
  });
  assert.equal(overlappingUpdate.status, 409);
  assert.equal((await request(`/api/institution/zones/${zone.id}`, "DELETE")).status, 409);
  assert.equal((await request(`/api/institution/timetable/${overlappingPeriod.id}`, "DELETE")).status, 200);
  assert.equal((await request(`/api/institution/timetable/${period.id}`, "DELETE")).status, 200);

  database.prepare(`
    INSERT INTO zone_events (id, institution_id, student_id, zone_id, source_event_id, event_type, occurred_at)
    VALUES (?, ?, ?, ?, ?, 'ENTER', ?)
  `).run(randomUUID(), institutionId, student.id, zone.id, "setup-event-1", Date.now());
  const zoneWithHistoryDelete = await request(`/api/institution/zones/${zone.id}`, "DELETE");
  assert.equal(zoneWithHistoryDelete.status, 409);
  const unusedZoneResponse = await request("/api/institution/zones", "POST", { name: "Temporary Gate", type: "gate" });
  const unusedZone = (await unusedZoneResponse.json()).zone;
  assert.equal((await request(`/api/institution/zones/${unusedZone.id}`, "DELETE")).status, 200);

  const emptyClassResponse = await request("/api/institution/classes", "POST", { name: "Empty Grade" });
  const emptyClass = (await emptyClassResponse.json()).class;
  const emptySection = { id: emptyClass.defaultSectionId };
  const emptyPeriodResponse = await request("/api/institution/timetable", "POST", {
    sectionId: emptySection.id,
    subject: "Art",
    dayOfWeek: 5,
    startsAt: "13:00",
    endsAt: "14:00"
  });
  assert.equal(emptyPeriodResponse.status, 201);
  const deleteEmptyClass = await request(`/api/institution/classes/${emptyClass.id}`, "DELETE");
  assert.equal(deleteEmptyClass.status, 200);
  assert.equal((await request("/api/institution/timetable")).status, 200);
  const remainingPeriods = await (await request("/api/institution/timetable")).json();
  assert.equal(remainingPeriods.periods.some((entry) => entry.sectionId === emptySection.id), false);
});

test("class payment summary expands to institution-scoped student fee details", async (t) => {
  const database = createDatabase(":memory:");
  const institutionId = randomUUID();
  const staffId = randomUUID();
  database.prepare("INSERT INTO institutions (id, name, is_active) VALUES (?, ?, 1)")
    .run(institutionId, "Class Fee Details School");
  database.prepare("INSERT INTO users (id, email, password_hash, role, institution_id, email_verified) VALUES (?, ?, ?, 'institution', ?, 1)")
    .run(staffId, "staff@class-fees.test", await hashPassword("StrongPass!2026"), institutionId);

  const server = createBackendServer({ database, recordKey: Buffer.alloc(32, 53), runBackgroundJobs: false });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  t.after(async () => {
    await new Promise((resolve) => server.close(resolve));
    server.closeDatabase();
  });

  const baseUrl = `http://127.0.0.1:${server.address().port}`;
  const login = await fetch(`${baseUrl}/api/auth/institution/login`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ email: "staff@class-fees.test", password: "StrongPass!2026" })
  });
  assert.equal(login.status, 200);
  const cookie = login.headers.get("set-cookie").split(";")[0];
  const request = (url, method = "GET", body) => fetch(`${baseUrl}${url}`, {
    method,
    headers: {
      Cookie: cookie,
      ...(body === undefined ? {} : { "Content-Type": "application/json" })
    },
    ...(body === undefined ? {} : { body: JSON.stringify(body) })
  });

  const classResponse = await request("/api/institution/classes", "POST", { name: "LKG" });
  const schoolClass = (await classResponse.json()).class;
  assert.equal(classResponse.status, 201);
  const section = { id: schoolClass.defaultSectionId };

  const dueStudentResponse = await request("/api/institution/students", "POST", {
    studentId: "LKG-B-001",
    name: "Due Student",
    classId: schoolClass.id,
    sectionId: section.id,
    joiningDate: addMonthsClamped(dateInTimeZone(), -1),
    monthlyFee: "850"
  });
  assert.equal(dueStudentResponse.status, 201);
  const notYetDueResponse = await request("/api/institution/students", "POST", {
    studentId: "LKG-B-002",
    name: "New Student",
    classId: schoolClass.id,
    sectionId: section.id,
    joiningDate: dateInTimeZone(),
    monthlyFee: "850"
  });
  assert.equal(notYetDueResponse.status, 201);
  const noFeeResponse = await request("/api/institution/students", "POST", {
    studentId: "LKG-B-003",
    name: "No Fee Student",
    classId: schoolClass.id,
    sectionId: section.id,
    joiningDate: dateInTimeZone(),
    monthlyFee: "0"
  });
  assert.equal(noFeeResponse.status, 201);

  const detailsUrl = `/api/institution/payments/students?classId=${schoolClass.id}&sectionId=${section.id}`;
  const detailsResponse = await request(detailsUrl);
  assert.equal(detailsResponse.status, 200);
  const details = await detailsResponse.json();
  assert.equal(details.students.length, 3);
  const dueStudent = details.students.find((student) => student.studentId === "LKG-B-001");
  const notYetDueStudent = details.students.find((student) => student.studentId === "LKG-B-002");
  const noFeeStudent = details.students.find((student) => student.studentId === "LKG-B-003");
  assert.equal(dueStudent.feeStatus, "pending");
  assert.equal(dueStudent.dueAmountPaise, 85000);
  assert.ok(dueStudent.dueDate);
  assert.equal(notYetDueStudent.feeStatus, "not_yet_due");
  assert.equal(notYetDueStudent.feeCycleId, null);
  assert.equal(noFeeStudent.feeStatus, "no_fee");

  const summaryResponse = await request("/api/institution/payments");
  assert.equal(summaryResponse.status, 200);
  const summary = await summaryResponse.json();
  const group = summary.classSummary.find((item) => item.classId === schoolClass.id && item.sectionId === section.id);
  assert.ok(group);
  assert.equal(group.studentCount, 3);
  assert.equal(group.unpaidDues, 1);
  assert.equal(group.generatedDues, 1);
  assert.equal(group.notYetDueStudents, 1);
  assert.equal(group.noFeeStudents, 1);

  const paidResponse = await request(`/api/institution/payments/${dueStudent.feeCycleId}/mark-paid`, "POST", {});
  assert.equal(paidResponse.status, 200);
  const afterPayment = await request(detailsUrl);
  const updatedDetails = await afterPayment.json();
  assert.equal(updatedDetails.students.find((student) => student.studentId === "LKG-B-001").feeStatus, "paid");
  assert.equal((await request(`/api/institution/payments/students?classId=${randomUUID()}&sectionId=${section.id}`)).status, 404);
});
