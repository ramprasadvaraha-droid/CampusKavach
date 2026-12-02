import assert from "node:assert/strict";
import { mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import test from "node:test";
import { randomUUID } from "node:crypto";
import { createBackendServer, processAttendanceAlerts } from "../server.mjs";
import { addMonthsClamped, dateInTimeZone, parseMonthlyFeePaise, processFeeReminders, validateJoiningDate } from "../lib/billing.mjs";
import { toPostgresSql } from "../lib/neon-database.mjs";
import { createDatabase } from "../lib/database.mjs";
import { assertPassword, hashPassword } from "../lib/security.mjs";
import { prepareStudentCsvImport } from "../lib/student-csv.mjs";

test("password policy accepts eight-character complex passwords and rejects weak ones", () => {
  assert.doesNotThrow(() => assertPassword("V8!qL3@x"));
  assert.throws(() => assertPassword("short1!"), /8 to 128 characters/);
  assert.throws(() => assertPassword("password1!"), /uppercase letter/);
  assert.throws(() => assertPassword("Password!"), /number/);
  assert.throws(() => assertPassword("Password1"), /special character/);
  assert.throws(() => assertPassword("V8qL3xx "), /special character/);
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
    bleGatewayToken: "test-ble-token"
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
  const markPaidResponse = await post(`/api/institution/payments/${paymentList.payments[0].id}/mark-paid`, {}, staffCookie);
  assert.equal(markPaidResponse.status, 200);
  const afterPaymentResponse = await fetch(`${baseUrl}/api/institution/payments`, { headers: { Cookie: staffCookie } });
  assert.equal((await afterPaymentResponse.json()).payments[0].status, "paid");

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
  const parentAttendanceAlerts = await fetch(`${baseUrl}/api/parent/attendance-alerts`, { headers: { Cookie: guardianSessionCookie } });
  assert.equal(parentAttendanceAlerts.status, 200);
  const parentAlertResult = await parentAttendanceAlerts.json();
  assert.equal(parentAlertResult.alerts.length, 1);
  assert.equal(parentAlertResult.alerts[0].type, "parent_4h");
  assert.equal(parentAlertResult.alerts[0].studentId, registeredStudent.studentId);
  assert.equal("parentPhone" in linkedChildren.children[0], false);

  const parentDashboard = await fetch(`${baseUrl}/parent-dashboard.html`, { headers: { Cookie: guardianSessionCookie }, redirect: "manual" });
  assert.equal(parentDashboard.status, 200);
  assert.match(await parentDashboard.text(), /Your children|Request permission/);

  const requestStart = Date.now() + 60 * 60 * 1000;
  const unlinkedStudentResponse = await post("/api/institution/students", {
    name: "Taylor Unlinked",
    studentId: "ESSL-UNLINKED-1"
  }, staffCookie);
  const unlinkedStudent = (await unlinkedStudentResponse.json()).student;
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
  assert.match(dashboardHtml, /Institution setup checklist/);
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
  assert.match(await paymentWorkspace.text(), /Payment status/);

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
  const sectionResponse = await request(`/api/institution/classes/${schoolClass.id}/sections`, "POST", { name: "A" }, institutionCookie);
  assert.equal(sectionResponse.status, 201);
  const section = (await sectionResponse.json()).section;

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
  assert.equal(student.sectionId, section.id);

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
  const attendanceResponse = await request(`/api/institution/class-attendance?date=${today}`, "GET", undefined, institutionCookie);
  assert.equal(attendanceResponse.status, 200);
  const attendance = (await attendanceResponse.json()).attendance[0];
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
  assert.equal(archivedRecord.sectionId, section.id);
  assert.equal(database.prepare("SELECT COUNT(*) AS count FROM students WHERE id = ?").get(student.id).count, 1);
  assert.equal(database.prepare("SELECT COUNT(*) AS count FROM fee_cycles WHERE student_id = ?").get(student.id).count, retainedBeforeArchive.fees);
  assert.equal(database.prepare("SELECT COUNT(*) AS count FROM leave_requests WHERE student_id = ?").get(student.id).count, retainedBeforeArchive.leaves);
  assert.equal(database.prepare("SELECT COUNT(*) AS count FROM zone_events WHERE student_id = ?").get(student.id).count, retainedBeforeArchive.zoneEvents);
  assert.equal(database.prepare("SELECT ended_at IS NOT NULL AS ended FROM student_enrollments WHERE student_id = ?").get(student.id).ended, 1);
  const historicalAttendance = await request(`/api/institution/class-attendance?date=${today}`, "GET", undefined, institutionCookie);
  assert.ok((await historicalAttendance.json()).attendance[0].students.some((record) => record.id === student.id));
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
  const sectionResponse = await request(`/api/institution/classes/${schoolClass.id}/sections`, "POST", { name: "A" }, staffCookie);
  assert.equal(sectionResponse.status, 201);
  const section = (await sectionResponse.json()).section;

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
  assert.equal(enrolled.student.sectionId, section.id);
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

test("school setup items can be edited and safely deleted", async (t) => {
  const database = createDatabase(":memory:");
  const institutionId = randomUUID();
  const staffId = randomUUID();
  database.prepare("INSERT INTO institutions (id, name, is_active) VALUES (?, ?, 1)")
    .run(institutionId, "Setup Management School");
  database.prepare("INSERT INTO users (id, email, password_hash, role, institution_id, email_verified) VALUES (?, ?, ?, 'institution', ?, 1)")
    .run(staffId, "staff@setup.test", await hashPassword("StrongPass!2026"), institutionId);

  const server = createBackendServer({ database, recordKey: Buffer.alloc(32, 37), runBackgroundJobs: false });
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
  const duplicateClassName = await request(`/api/institution/classes/${firstClass.id}`, "PATCH", { name: "Grade 8" });
  assert.equal(duplicateClassName.status, 409);
  const renameClass = await request(`/api/institution/classes/${firstClass.id}`, "PATCH", { name: "Grade 9" });
  assert.equal(renameClass.status, 200);

  const sectionAResponse = await request(`/api/institution/classes/${firstClass.id}/sections`, "POST", { name: "A" });
  const sectionA = (await sectionAResponse.json()).section;
  assert.equal(sectionAResponse.status, 201);
  const sectionBResponse = await request(`/api/institution/classes/${firstClass.id}/sections`, "POST", { name: "B" });
  const sectionB = (await sectionBResponse.json()).section;
  assert.equal(sectionBResponse.status, 201);
  const duplicateSectionName = await request(`/api/institution/classes/${firstClass.id}/sections/${sectionB.id}`, "PATCH", { name: "A" });
  assert.equal(duplicateSectionName.status, 409);
  const renameSection = await request(`/api/institution/classes/${firstClass.id}/sections/${sectionA.id}`, "PATCH", { name: "Primary" });
  assert.equal(renameSection.status, 200);

  const studentResponse = await request("/api/institution/students", "POST", {
    studentId: "SETUP-001",
    name: "Setup Student",
    classId: firstClass.id,
    sectionId: sectionA.id,
    joiningDate: dateInTimeZone(),
    monthlyFee: "0"
  });
  assert.equal(studentResponse.status, 201);
  assert.equal((await request(`/api/institution/classes/${firstClass.id}/sections/${sectionA.id}`, "DELETE")).status, 409);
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

  const student = (await studentResponse.json()).student;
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
  const emptySectionResponse = await request(`/api/institution/classes/${emptyClass.id}/sections`, "POST", { name: "A" });
  const emptySection = (await emptySectionResponse.json()).section;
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
  const sectionResponse = await request(`/api/institution/classes/${schoolClass.id}/sections`, "POST", { name: "B" });
  const section = (await sectionResponse.json()).section;
  assert.equal(sectionResponse.status, 201);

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
