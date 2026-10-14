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

test("rent cycles follow the joining-day anniversary and reminders repeat every 48 hours until paid", async (t) => {
  const database = createDatabase(":memory:");
  t.after(() => database.close());
  assert.equal(addMonthsClamped("2026-01-31", 1), "2026-02-28");
  assert.equal(addMonthsClamped("2028-01-31", 1), "2028-02-29");
  assert.equal(addMonthsClamped("2026-01-31", 2), "2026-03-31");
  assert.equal(parseMonthlyFeePaise("₹6,500.50"), 650050);
  assert.throws(() => parseMonthlyFeePaise("6500.999"), /valid monthly rent/);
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
    WHATSAPP_FEE_TEMPLATE_NAME: "rent_due",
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

  const server = createBackendServer({ database, recordKey: Buffer.alloc(32, 19), esslWebhookToken: "test-essl-token" });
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
    institutionName: null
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
    joiningDate: addMonthsClamped(dateInTimeZone(), -1),
    monthlyFee: "6500.00",
    parentName: "Morgan Lee",
    parentPhone: "+1 555 010 0110",
    reminder: true
  }, staffCookie);
  assert.equal(studentResponse.status, 201);
  const registeredStudent = (await studentResponse.json()).student;
  assert.equal(registeredStudent.status, "Inside");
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
  assert.match(dashboardHtml, /A safer, calmer campus begins/);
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

  const server = createBackendServer({ database, recordKey: Buffer.alloc(32, 23) });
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

  const resetResponse = await fetch(`${baseUrl}/api/institution/request-reset`, {
    method: "POST",
    headers: { "Content-Type": "application/json", Cookie: institutionCookie },
    body: JSON.stringify({ email: "admin@riverdale.test" })
  });
  assert.equal(resetResponse.status, 200);
  const resetBody = await resetResponse.json();
  assert.match(resetBody.setupUrl, /institution-setup.html\?token=/);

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
