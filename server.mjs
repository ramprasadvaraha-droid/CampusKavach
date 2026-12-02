import { createServer } from "node:http";
import { randomBytes, randomUUID, timingSafeEqual } from "node:crypto";
import { readFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createApplicationDatabase } from "./lib/application-database.mjs";
import { isSmtpConfigured, sendInstitutionSetupEmail } from "./lib/email.mjs";
import {
  createDueFeeCycles,
  dateInTimeZone,
  formatRupees,
  getWhatsAppFeeConfig,
  parseMonthlyFeePaise,
  processFeeReminders,
  validateJoiningDate
} from "./lib/billing.mjs";
import {
  INSTITUTION_FEATURE_LABELS,
  normalizeInstitutionFeatures,
  parseInstitutionFeatures
} from "./lib/features.mjs";
import {
  assertPassword,
  fingerprintParentContact,
  fingerprintParentRecord,
  hashPassword,
  hashSessionToken,
  isValidEmail,
  loadRecordKey,
  normalizeEmail,
  verifyPassword
} from "./lib/security.mjs";

const PORT = Number.parseInt(process.env.PORT || "3000", 10);
const HOST = process.env.HOST || "127.0.0.1";
const BODY_LIMIT = 16 * 1024;
const SESSION_SECONDS = 8 * 60 * 60;
const RATE_WINDOW_MS = 15 * 60 * 1000;
const LOGIN_ATTEMPTS = 10;
const PARENT_ATTEMPTS = 8;
const projectRoot = path.dirname(fileURLToPath(import.meta.url));
const staticPages = new Map([
  ["/", "index.html"],
  ["/index.html", "index.html"],
  ["/portal.html", "portal.html"],
  ["/institution-login.html", "institution-login.html"],
  ["/institution-dashboard.html", "institution-dashboard.html"],
  ["/institution-students.html", "institution-students.html"],
  ["/institution-admissions.html", "institution-admissions.html"],
  ["/apply.html", "apply.html"],
  ["/institution-school.html", "institution-school.html"],
  ["/institution-payments.html", "institution-payments.html"],
  ["/institution-rooms.html", "institution-rooms.html"],
  ["/institution-permissions.html", "institution-permissions.html"],
  ["/student-detail.html", "student-detail.html"],
  ["/institution-setup.html", "institution-setup.html"],
  ["/owner-login.html", "owner-login.html"],
  ["/owner-dashboard.html", "owner-dashboard.html"],
  ["/parent-portal.html", "parent-portal.html"],
  ["/parent-dashboard.html", "parent-dashboard.html"]
]);
const staticAssets = new Map([
  ["/lib/student-csv.mjs", "lib/student-csv.mjs"],
  ["/assets/admissions.js", "assets/admissions.js"],
  ["/assets/admission-application.js", "assets/admission-application.js"],
  ["/assets/site.css", "assets/site.css"],
  ["/assets/site.js", "assets/site.js"]
]);
const VALID_INSTITUTION_TYPES = new Set(["college", "school", "hostel"]);
const dummyPasswordHash = await hashPassword(`Aa1!${randomBytes(24).toString("base64url")}`);

class HttpError extends Error {
  constructor(statusCode, message) {
    super(message);
    this.statusCode = statusCode;
  }
}

function sendJson(response, statusCode, value, extraHeaders = {}) {
  response.writeHead(statusCode, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    ...extraHeaders
  });
  response.end(JSON.stringify(value));
}

function addSecurityHeaders(response) {
  response.setHeader("X-Content-Type-Options", "nosniff");
  response.setHeader("X-Frame-Options", "DENY");
  response.setHeader("Referrer-Policy", "no-referrer");
  response.setHeader("Permissions-Policy", "camera=(), microphone=(), geolocation=()");
}

function ensureSameOrigin(request) {
  const origin = request.headers.origin;
  const fetchSite = request.headers["sec-fetch-site"];
  if (fetchSite === "cross-site" || origin === "null") {
    throw new HttpError(403, "Cross-site requests are not allowed.");
  }
  if (origin) {
    let originUrl;
    try {
      originUrl = new URL(origin);
    } catch {
      throw new HttpError(403, "Invalid request origin.");
    }
    if (originUrl.host !== request.headers.host) {
      throw new HttpError(403, "Cross-site requests are not allowed.");
    }
  }
}

async function readJson(request) {
  const contentType = request.headers["content-type"]?.split(";")[0].trim().toLowerCase();
  if (contentType !== "application/json") {
    throw new HttpError(415, "Send request data as JSON.");
  }

  if (request.body !== undefined) {
    let value;
    if (request.body && typeof request.body === "object" && !Buffer.isBuffer(request.body)) {
      value = request.body;
    } else {
      try {
        value = JSON.parse(Buffer.isBuffer(request.body) ? request.body.toString("utf8") : String(request.body));
      } catch {
        throw new HttpError(400, "Request body must be valid JSON.");
      }
    }
    if (!value || typeof value !== "object" || Array.isArray(value)) {
      throw new HttpError(400, "Request body must be a JSON object.");
    }
    return value;
  }

  const chunks = [];
  let totalBytes = 0;
  for await (const chunk of request) {
    totalBytes += chunk.length;
    if (totalBytes > BODY_LIMIT) {
      throw new HttpError(413, "Request body is too large.");
    }
    chunks.push(chunk);
  }

  if (totalBytes === 0) return {};
  let value;
  try {
    value = JSON.parse(Buffer.concat(chunks).toString("utf8"));
  } catch {
    throw new HttpError(400, "Request body must be valid JSON.");
  }
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    throw new HttpError(400, "Request body must be a JSON object.");
  }
  return value;
}

function consumeRateLimit(limits, request, scope, maximum) {
  const now = Date.now();
  const client = request.socket.remoteAddress || "unknown";
  const key = `${client}:${scope}`;
  let record = limits.get(key);
  if (!record || record.resetAt <= now) {
    record = { count: 0, resetAt: now + RATE_WINDOW_MS };
    limits.set(key, record);
  }
  if (record.count >= maximum) return Math.max(1, Math.ceil((record.resetAt - now) / 1000));
  record.count += 1;

  if (limits.size > 1000) {
    for (const [entry, value] of limits) {
      if (value.resetAt <= now) limits.delete(entry);
    }
  }
  return 0;
}

function readCookies(request) {
  const cookies = new Map();
  for (const part of (request.headers.cookie || "").split(";")) {
    const separator = part.indexOf("=");
    if (separator < 0) continue;
    cookies.set(part.slice(0, separator).trim(), part.slice(separator + 1).trim());
  }
  return cookies;
}

function setSessionCookie(response, token) {
  const secure = process.env.NODE_ENV === "production" ? "; Secure" : "";
  response.setHeader("Set-Cookie", `ck_session=${token}; Path=/; HttpOnly; SameSite=Strict; Max-Age=${SESSION_SECONDS}${secure}`);
}

function clearSessionCookie(response) {
  const secure = process.env.NODE_ENV === "production" ? "; Secure" : "";
  response.setHeader("Set-Cookie", `ck_session=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0${secure}`);
}

async function issueSession(database, response, principal) {
  const token = randomBytes(32).toString("base64url");
  const expiresAt = Date.now() + SESSION_SECONDS * 1000;
  await database.prepare("DELETE FROM sessions WHERE expires_at <= ?").run(Date.now());
  await database.prepare(`
    INSERT INTO sessions (token_hash, role, user_id, parent_record_id, institution_id, expires_at)
    VALUES (?, ?, ?, ?, ?, ?)
  `).run(
    hashSessionToken(token),
    principal.role,
    principal.userId ?? null,
    principal.parentRecordId ?? null,
    principal.institutionId ?? null,
    expiresAt
  );
  setSessionCookie(response, token);
}

async function findSession(database, request) {
  const token = readCookies(request).get("ck_session");
  if (!token || !/^[A-Za-z0-9_-]{40,50}$/.test(token)) return null;
  const session = await database.prepare(`
        SELECT sessions.role, sessions.user_id, sessions.parent_record_id, sessions.institution_id,
          users.email, institutions.name AS institution_name,
          institutions.is_active AS institution_is_active,
          institutions.features_json AS institution_features_json
    FROM sessions
    LEFT JOIN users ON users.id = sessions.user_id
    LEFT JOIN institutions ON institutions.id = sessions.institution_id
    WHERE sessions.token_hash = ? AND sessions.expires_at > ?
  `).get(hashSessionToken(token), Date.now());
  if (!session) return null;
  if (session.institution_id && session.institution_is_active !== 1) {
    await database.prepare("DELETE FROM sessions WHERE token_hash = ?").run(hashSessionToken(token));
    return null;
  }
  return {
    ...session,
    features: session.institution_id ? parseInstitutionFeatures(session.institution_features_json) : null
  };
}

function requireRole(session, role) {
  if (!session || session.role !== role) throw new HttpError(401, "Sign in to continue.");
}

function requireFeatures(session, ...features) {
  for (const feature of features) {
    if (!session.features?.[feature]) {
      throw new HttpError(403, `The ${INSTITUTION_FEATURE_LABELS[feature]} feature is not enabled for this institution.`);
    }
  }
}

function requiredFeaturesForRoute(route) {
  const path = route.slice(route.indexOf(" ") + 1);
  if (path === "/api/parent/verify" || path.startsWith("/api/integrations/")) return [];
  if (path.startsWith("/api/parent/fees") || path.startsWith("/api/parent/fee-responses")) {
    return ["parentPortal", "feeManagement"];
  }
  if (path.startsWith("/api/parent/locations") || path.startsWith("/api/parent/location-consent")
    || path.startsWith("/api/parent/attendance-alerts")) {
    return ["parentPortal", "locationMonitoring"];
  }
  if (path.startsWith("/api/parent/leave-requests")) return ["parentPortal", "schoolOperations"];
  if (path.startsWith("/api/parent/permission-requests")) return ["parentPortal"];
  if (path.startsWith("/api/parent/")) return ["parentPortal"];
  if (path === "/api/institution/layout" || path.startsWith("/api/institution/rooms")) {
    return ["hostelManagement"];
  }
  if (path.startsWith("/api/institution/classes") || path.startsWith("/api/institution/timetable")
    || path === "/api/institution/class-attendance") {
    return path === "/api/institution/class-attendance"
      ? ["schoolOperations", "locationMonitoring"]
      : ["schoolOperations"];
  }
  if (path.startsWith("/api/institution/admissions")) return ["schoolOperations"];
  if (path.startsWith("/api/institution/leave-requests")) return ["schoolOperations"];
  if (path.startsWith("/api/institution/zones") || path.startsWith("/api/institution/attendance/alerts")) {
    return ["locationMonitoring"];
  }
  if (path.startsWith("/api/institution/payments")) return ["feeManagement"];
  if (path.startsWith("/api/institution/parent-records") || path.startsWith("/api/institution/permission-requests")) {
    return ["parentPortal"];
  }
  return [];
}

const ADMISSION_STATUSES = new Set([
  "submitted", "under_review", "offered", "waitlisted", "declined", "accepted", "enrolled", "withdrawn"
]);
const ADMISSION_TRANSITIONS = {
  submitted: new Set(["under_review", "waitlisted", "declined", "withdrawn"]),
  under_review: new Set(["offered", "waitlisted", "declined", "withdrawn"]),
  offered: new Set(["accepted", "waitlisted", "declined", "withdrawn"]),
  waitlisted: new Set(["offered", "declined", "withdrawn"]),
  declined: new Set(),
  accepted: new Set(["withdrawn"]),
  enrolled: new Set(),
  withdrawn: new Set()
};

function defaultAcademicYear(now = Date.now()) {
  const [year, month] = dateInTimeZone(now).split("-").map(Number);
  const startYear = month >= 4 ? year : year - 1;
  return `${startYear}-${String((startYear + 1) % 100).padStart(2, "0")}`;
}

function admissionText(value, label, maximum, required = false) {
  const text = String(value ?? "").trim();
  if (required && !text) throw new HttpError(400, `${label} is required.`);
  if (text.length > maximum) throw new HttpError(400, `${label} must be ${maximum} characters or fewer.`);
  return text;
}

function normalizeAdmissionInput(body, recordKey) {
  const studentName = admissionText(body.studentName, "Student name", 120, true);
  const requestedClass = admissionText(body.requestedClass, "Applying for class or grade", 80, true);
  const academicYear = admissionText(body.academicYear || defaultAcademicYear(), "Academic year", 7, true);
  const academicYearMatch = academicYear.match(/^(20\d{2})-(\d{2})$/);
  if (!academicYearMatch || Number(academicYearMatch[2]) !== (Number(academicYearMatch[1]) + 1) % 100) {
    throw new HttpError(400, "Enter the academic year in YYYY-YY format, such as 2026-27.");
  }
  const guardianName = admissionText(body.guardianName, "Parent or guardian name", 120, true);
  const guardianMobile = admissionText(body.guardianMobile, "Parent or guardian mobile", 32, true);
  try {
    fingerprintParentContact(guardianMobile, recordKey);
  } catch {
    throw new HttpError(400, "Enter a valid parent or guardian mobile number.");
  }
  const guardianEmail = admissionText(body.guardianEmail, "Parent or guardian email", 254);
  if (guardianEmail && !isValidEmail(guardianEmail)) throw new HttpError(400, "Enter a valid parent or guardian email.");
  const dateOfBirth = admissionText(body.dateOfBirth, "Date of birth", 10);
  if (dateOfBirth) {
    const parsedDate = new Date(`${dateOfBirth}T00:00:00.000Z`);
    if (!/^\d{4}-\d{2}-\d{2}$/.test(dateOfBirth)
      || Number.isNaN(parsedDate.getTime())
      || parsedDate.toISOString().slice(0, 10) !== dateOfBirth
      || dateOfBirth > dateInTimeZone(Date.now())) {
      throw new HttpError(400, "Enter a valid date of birth that is not in the future.");
    }
  }
  return {
    studentName,
    dateOfBirth: dateOfBirth || null,
    requestedClass,
    academicYear,
    previousSchool: admissionText(body.previousSchool, "Previous school", 150),
    guardianName,
    guardianMobile,
    guardianEmail: guardianEmail ? normalizeEmail(guardianEmail) : "",
    applicationNote: admissionText(body.applicationNote, "Application note", 1000)
  };
}

function serializeAdmission(row) {
  return {
    id: row.id,
    referenceNumber: row.reference_number,
    academicYear: row.academic_year,
    studentName: row.student_name,
    dateOfBirth: row.date_of_birth,
    requestedClass: row.requested_class,
    previousSchool: row.previous_school,
    guardianName: row.guardian_name,
    guardianMobile: row.guardian_mobile,
    guardianEmail: row.guardian_email,
    applicationNote: row.application_note,
    applicationSource: row.application_source,
    status: row.status,
    reviewNote: row.review_note,
    enrolledStudentId: row.enrolled_student_id,
    createdAt: row.created_at,
    updatedAt: row.updated_at
  };
}

const VALID_ZONE_TYPES = new Set(["gate", "classroom", "ground", "library", "bus", "other"]);

function normalizeTimetableInput(body) {
  const sectionId = String(body.sectionId || "").trim();
  const subject = String(body.subject || "").trim();
  const teacherName = String(body.teacherName || "").trim();
  const dayOfWeek = Number(body.dayOfWeek);
  const startsAt = String(body.startsAt || "").trim();
  const endsAt = String(body.endsAt || "").trim();
  const zoneId = String(body.zoneId || "").trim() || null;
  if (!sectionId || subject.length < 1 || subject.length > 100 || teacherName.length > 100
    || !Number.isInteger(dayOfWeek) || dayOfWeek < 0 || dayOfWeek > 6
    || !/^(?:[01]\d|2[0-3]):[0-5]\d$/.test(startsAt)
    || !/^(?:[01]\d|2[0-3]):[0-5]\d$/.test(endsAt) || endsAt <= startsAt) {
    throw new HttpError(400, "Provide a section, subject, weekday, and valid start/end times.");
  }
  return { sectionId, subject, teacherName, dayOfWeek, startsAt, endsAt, zoneId };
}

async function validateTimetableReferences(database, institutionId, period) {
  const section = await database.prepare("SELECT id FROM sections WHERE id = ? AND institution_id = ?")
    .get(period.sectionId, institutionId);
  if (!section) throw new HttpError(400, "Choose a section belonging to this institution.");
  if (period.zoneId) {
    const zone = await database.prepare("SELECT id FROM campus_zones WHERE id = ? AND institution_id = ? AND is_active = 1")
      .get(period.zoneId, institutionId);
    if (!zone) throw new HttpError(400, "Choose an active zone belonging to this institution.");
  }
}

async function assertTimetablePeriodDoesNotOverlap(database, institutionId, period, excludedPeriodId = null) {
  const excludeCurrentPeriod = excludedPeriodId ? "AND id != ?" : "";
  const parameters = [institutionId, period.sectionId, period.dayOfWeek, period.endsAt, period.startsAt];
  if (excludedPeriodId) parameters.push(excludedPeriodId);
  const overlap = await database.prepare(`
    SELECT id FROM timetable_periods
    WHERE institution_id = ? AND section_id = ? AND day_of_week = ?
      AND starts_at < ? AND ends_at > ? ${excludeCurrentPeriod}
    LIMIT 1
  `).get(...parameters);
  if (overlap) throw new HttpError(409, "This period overlaps another timetable entry for the section.");
}

async function insertAdmissionApplication(database, {
  institutionId, application, source, createdBy = null
}) {
  const id = randomUUID();
  const referenceNumber = `ADM-${id.slice(0, 8).toUpperCase()}`;
  const timestamp = Date.now();
  await database.prepare(`
    INSERT INTO admission_applications
      (id, institution_id, reference_number, academic_year, student_name, date_of_birth, requested_class,
       previous_school, guardian_name, guardian_mobile, guardian_email, application_note, application_source,
       created_by, created_at, updated_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  `).run(
    id,
    institutionId,
    referenceNumber,
    application.academicYear,
    application.studentName,
    application.dateOfBirth,
    application.requestedClass,
    application.previousSchool,
    application.guardianName,
    application.guardianMobile,
    application.guardianEmail,
    application.applicationNote,
    source,
    createdBy,
    timestamp,
    timestamp
  );
  const row = await database.prepare("SELECT * FROM admission_applications WHERE id = ? AND institution_id = ?")
    .get(id, institutionId);
  return serializeAdmission(row);
}

async function requireInstitutionFeature(database, institutionId, feature) {
  const institution = await database.prepare("SELECT features_json FROM institutions WHERE id = ?").get(institutionId);
  if (!institution) throw new HttpError(404, "Institution not found.");
  requireFeatures({ features: parseInstitutionFeatures(institution.features_json) }, feature);
}

export async function processAttendanceAlerts(database, now = Date.now()) {
  const outsideStudents = await database.prepare(`
    SELECT students.id, students.institution_id, students.outside_since, institutions.features_json
    FROM students
    JOIN institutions ON institutions.id = students.institution_id
    WHERE archived_at IS NULL AND status = 'Outside' AND outside_since IS NOT NULL
  `).all();
  const createAlert = database.prepare(`
    INSERT OR IGNORE INTO attendance_alerts
      (id, institution_id, student_id, episode_started_at, alert_type, delivery_status, created_at)
    VALUES (?, ?, ?, ?, ?, ?, ?)
  `);

  for (const student of outsideStudents) {
    const features = parseInstitutionFeatures(student.features_json);
    if (!features.locationMonitoring) continue;
    const outsideDuration = now - student.outside_since;
    if (features.hostelManagement && outsideDuration >= 2 * 60 * 60 * 1000) {
      await createAlert.run(randomUUID(), student.institution_id, student.id, student.outside_since, "warden_2h", "not_applicable", now);
    }
    if (features.parentPortal && outsideDuration >= 4 * 60 * 60 * 1000) {
      await createAlert.run(randomUUID(), student.institution_id, student.id, student.outside_since, "parent_4h", "pending", now);
    }
  }
}

function normalizeStudentRow(student, features) {
  const normalized = {
    id: student.id,
    studentId: student.student_id,
    classId: student.class_id || null,
    sectionId: student.section_id || null,
    bleTagId: student.ble_tag_id || "",
    name: student.name,
    room: student.room,
    bedNumber: student.bed_number ?? null,
    joiningDate: student.joining_date,
    monthlyFeePaise: student.monthly_fee_paise,
    fee: formatRupees(student.monthly_fee_paise || 0),
    parentName: student.parent_name,
    parentPhone: student.parent_phone,
    reminder: student.reminder_consent === 1,
    fee: student.fee,
    status: student.status,
    outsideSince: student.outside_since,
    archivedAt: student.archived_at ?? null
  };
  if (!features.schoolOperations) {
    delete normalized.classId;
    delete normalized.sectionId;
  }
  if (!features.hostelManagement) {
    delete normalized.room;
    delete normalized.bedNumber;
  }
  if (!features.feeManagement) {
    delete normalized.monthlyFeePaise;
    delete normalized.fee;
    delete normalized.reminder;
  }
  if (!features.locationMonitoring) {
    delete normalized.bleTagId;
    delete normalized.status;
    delete normalized.outsideSince;
  }
  return normalized;
}

async function validateClassAssignment(database, institutionId, classIdValue, sectionIdValue) {
  let classId = String(classIdValue || "").trim() || null;
  const sectionId = String(sectionIdValue || "").trim() || null;
  if (classId) {
    const schoolClass = await database.prepare("SELECT id FROM classes WHERE id = ? AND institution_id = ?")
      .get(classId, institutionId);
    if (!schoolClass) throw new HttpError(400, "Choose a class belonging to this institution.");
  }
  if (sectionId) {
    const section = await database.prepare("SELECT id, class_id FROM sections WHERE id = ? AND institution_id = ?")
      .get(sectionId, institutionId);
    if (!section) throw new HttpError(400, "Choose a section belonging to this institution.");
    if (classId && classId !== section.class_id) throw new HttpError(400, "The selected section does not belong to that class.");
    classId = section.class_id;
  }
  return { classId, sectionId };
}

function schoolTimestamp(date, time, timeZone = process.env.SCHOOL_TIME_ZONE || "Asia/Kolkata") {
  if (!/^\d{4}-\d{2}-\d{2}$/.test(date) || !/^(?:[01]\d|2[0-3]):[0-5]\d$/.test(time)) return NaN;
  const [year, month, day] = date.split("-").map(Number);
  const [hour, minute] = time.split(":").map(Number);
  const desired = Date.UTC(year, month - 1, day, hour, minute);
  const normalized = new Date(desired);
  if (normalized.getUTCFullYear() !== year || normalized.getUTCMonth() !== month - 1 || normalized.getUTCDate() !== day) return NaN;
  let result = desired;
  const formatter = new Intl.DateTimeFormat("en-GB", {
    timeZone,
    year: "numeric",
    month: "2-digit",
    day: "2-digit",
    hour: "2-digit",
    minute: "2-digit",
    hourCycle: "h23"
  });
  for (let attempt = 0; attempt < 3; attempt += 1) {
    const parts = Object.fromEntries(formatter.formatToParts(new Date(result))
      .filter((part) => part.type !== "literal")
      .map((part) => [part.type, Number(part.value)]));
    const represented = Date.UTC(parts.year, parts.month - 1, parts.day, parts.hour, parts.minute);
    result += desired - represented;
  }
  return result;
}

async function getAvailableHostelRooms(database, institutionId, excludedStudentId = null) {
  const institution = await database.prepare("SELECT institution_type, layout_config, features_json FROM institutions WHERE id = ?").get(institutionId);
  if (!institution || !parseInstitutionFeatures(institution.features_json).hostelManagement) {
    return { type: institution?.institution_type || null, rooms: [] };
  }
  let storedLayout = {};
  try {
    storedLayout = JSON.parse(institution.layout_config || "{}");
  } catch {
    storedLayout = {};
  }
  const layout = sanitizeLayoutConfig({ type: "hostel", floors: Array.isArray(storedLayout.floors) ? storedLayout.floors : [] });
  const rooms = [];
  for (const floor of layout.floors) {
    for (const room of floor.rooms) {
      const value = `${floor.name} / ${room.name}`;
      const occupancyFilter = excludedStudentId ? "AND id != ?" : "";
      const occupancyParameters = excludedStudentId
        ? [institutionId, value, room.name, excludedStudentId]
        : [institutionId, value, room.name];
      const occupants = await database.prepare(`
        SELECT id, bed_number FROM students
        WHERE institution_id = ? AND archived_at IS NULL AND (room = ? OR room = ?) ${occupancyFilter}
      `).all(...occupancyParameters);
      const capacity = Math.max(1, Number(room.capacity) || 1);
      const occupancy = occupants.length;
      const available = Math.max(0, capacity - occupancy);
      const occupiedBedNumbers = new Set(occupants.map((occupant) => occupant.bed_number).filter(Number.isInteger));
      let unassignedOccupants = occupants.filter((occupant) => !Number.isInteger(occupant.bed_number)).length;
      for (let bedNumber = 1; bedNumber <= capacity && unassignedOccupants > 0; bedNumber += 1) {
        if (!occupiedBedNumbers.has(bedNumber)) {
          occupiedBedNumbers.add(bedNumber);
          unassignedOccupants -= 1;
        }
      }
      const bedNumbers = Array.from({ length: capacity }, (_, index) => index + 1)
        .filter((bedNumber) => !occupiedBedNumbers.has(bedNumber))
        .slice(0, available);
      if (available > 0) rooms.push({ value, floor: floor.name, name: room.name, capacity, occupied: occupancy, available, bedNumbers });
    }
  }
  return { type: "hostel", rooms };
}

async function getInstitutionRoomDashboard(database, institutionId) {
  const institution = await database.prepare("SELECT institution_type, layout_config, features_json FROM institutions WHERE id = ?").get(institutionId);
  if (!institution) return { type: null, floors: [], summary: { floors: 0, rooms: 0, beds: 0, occupied: 0, available: 0 } };
  if (!parseInstitutionFeatures(institution.features_json).hostelManagement) {
    return { type: institution.institution_type, floors: [], summary: { floors: 0, rooms: 0, beds: 0, occupied: 0, available: 0 } };
  }
  let storedLayout = {};
  try {
    storedLayout = JSON.parse(institution.layout_config || "{}");
  } catch {
    storedLayout = {};
  }
  const layout = sanitizeLayoutConfig({
    type: institution.institution_type || storedLayout.type || "hostel",
    floors: Array.isArray(storedLayout.floors) ? storedLayout.floors : []
  });
  const floors = await Promise.all(layout.floors.map(async (floor) => ({
    name: floor.name,
    rooms: await Promise.all(floor.rooms.map(async (room) => {
      const value = `${floor.name} / ${room.name}`;
      const occupants = await database.prepare(`
        SELECT student_id AS studentId, name FROM students
        WHERE institution_id = ? AND archived_at IS NULL AND (room = ? OR room = ?)
        ORDER BY LOWER(name)
      `).all(institutionId, value, room.name);
      const capacity = Math.max(1, Number(room.capacity) || 1);
      return {
        name: room.name,
        value,
        sharing: room.sharing,
        capacity,
        occupied: occupants.length,
        available: Math.max(0, capacity - occupants.length),
        occupants
      };
    }))
  })));
  const rooms = floors.flatMap((floor) => floor.rooms);
  const summary = {
    floors: floors.length,
    rooms: rooms.length,
    beds: rooms.reduce((total, room) => total + room.capacity, 0),
    occupied: rooms.reduce((total, room) => total + room.occupied, 0),
    available: rooms.reduce((total, room) => total + room.available, 0)
  };
  return { type: layout.type, floors, summary };
}

async function assertRoomAvailable(database, institutionId, roomValue, excludedStudentId = null) {
  if (!roomValue) return;
  const available = await getAvailableHostelRooms(database, institutionId, excludedStudentId);
  if (!available.rooms.some((room) => room.value === roomValue)) {
    throw new HttpError(409, "That room is full or is not available in this hostel's layout.");
  }
}

async function assertBedAvailable(database, institutionId, roomValue, bedNumber, excludedStudentId = null) {
  if (bedNumber === null || bedNumber === undefined || bedNumber === "") return;
  if (!Number.isInteger(bedNumber) || bedNumber < 1) throw new HttpError(400, "Choose a valid bed number.");
  const room = (await getAvailableHostelRooms(database, institutionId, excludedStudentId))
    .rooms.find((availableRoom) => availableRoom.value === roomValue);
  if (!room || !room.bedNumbers.includes(bedNumber)) {
    throw new HttpError(409, "That bed is already assigned or unavailable in this room.");
  }
}

function hasMatchingSecret(received, expected) {
  if (!expected || !received) return false;
  const receivedBytes = Buffer.from(received);
  const expectedBytes = Buffer.from(expected);
  return receivedBytes.length === expectedBytes.length && timingSafeEqual(receivedBytes, expectedBytes);
}

function isUniqueConstraintError(error) {
  return error.code === "ERR_SQLITE_CONSTRAINT_UNIQUE"
    || error.code === "23505"
    || /UNIQUE constraint failed/.test(error.message || "");
}

async function linkGuardianToStudent(database, { institutionId, studentId, name, externalStudentId, parentPhone }, recordKey) {
  if (!parentPhone) {
    await database.prepare("UPDATE students SET parent_contact_fingerprint = NULL, parent_phone = '' WHERE id = ? AND institution_id = ?")
      .run(studentId, institutionId);
    await database.prepare("UPDATE parent_records SET student_id = NULL WHERE student_id = ? AND institution_id = ?")
      .run(studentId, institutionId);
    return;
  }

  const contactFingerprint = fingerprintParentContact(parentPhone, recordKey);
  const matchFingerprint = fingerprintParentRecord({ studentName: name, studentId: externalStudentId, parentMobile: parentPhone }, recordKey);
  await database.prepare("UPDATE students SET parent_contact_fingerprint = ?, parent_phone = ? WHERE id = ? AND institution_id = ?")
    .run(contactFingerprint, parentPhone, studentId, institutionId);

  const existingRecord = await database.prepare("SELECT id FROM parent_records WHERE student_id = ? AND institution_id = ?")
    .get(studentId, institutionId);
  if (existingRecord) {
    try {
      await database.prepare("UPDATE parent_records SET match_fingerprint = ? WHERE id = ?")
        .run(matchFingerprint, existingRecord.id);
    } catch (error) {
      if (isUniqueConstraintError(error)) throw new HttpError(409, "These parent details are already linked to another student record.");
      throw error;
    }
  } else {
    await database.prepare(`
      INSERT OR IGNORE INTO parent_records (id, institution_id, match_fingerprint, student_id)
      VALUES (?, ?, ?, ?)
    `).run(randomUUID(), institutionId, matchFingerprint, studentId);
    const record = await database.prepare("SELECT id FROM parent_records WHERE institution_id = ? AND match_fingerprint = ?")
      .get(institutionId, matchFingerprint);
    if (!record) throw new HttpError(409, "These parent details are already registered with another institution.");
    await database.prepare("UPDATE parent_records SET student_id = ? WHERE id = ?")
      .run(studentId, record.id);
  }
}

async function backfillGuardianLinks(database, recordKey) {
  const students = await database.prepare(`
    SELECT id, institution_id AS institutionId, name, student_id AS externalStudentId, parent_phone AS parentPhone
    FROM students WHERE archived_at IS NULL AND TRIM(parent_phone) != '' AND parent_contact_fingerprint IS NULL
  `).all();
  for (const student of students) {
    try {
      await linkGuardianToStudent(database, student, recordKey);
    } catch {
      continue;
    }
  }
}

async function getParentChildren(database, session) {
  const verifiedChild = await database.prepare(`
    SELECT parent_records.student_id, students.parent_contact_fingerprint
    FROM parent_records
    LEFT JOIN students ON students.id = parent_records.student_id
    WHERE parent_records.id = ? AND parent_records.institution_id = ?
  `).get(session.parent_record_id, session.institution_id);
  if (!verifiedChild?.student_id) return [];

  const students = await (verifiedChild.parent_contact_fingerprint
    ? database.prepare(`
        SELECT id, name, student_id AS studentId, room, status, outside_since AS outsideSince
        FROM students
        WHERE institution_id = ? AND archived_at IS NULL AND parent_contact_fingerprint = ?
        ORDER BY LOWER(name)
      `).all(session.institution_id, verifiedChild.parent_contact_fingerprint)
    : database.prepare(`
        SELECT id, name, student_id AS studentId, room, status, outside_since AS outsideSince
        FROM students WHERE id = ? AND institution_id = ? AND archived_at IS NULL
      `).all(verifiedChild.student_id, session.institution_id));
  return students.map((student) => {
    const visibleStudent = { ...student };
    if (!session.features.hostelManagement) delete visibleStudent.room;
    if (!session.features.locationMonitoring) {
      delete visibleStudent.status;
      delete visibleStudent.outsideSince;
    }
    return visibleStudent;
  });
}

function validateEmailAndPassword(emailValue, password) {
  const email = normalizeEmail(emailValue);
  if (!isValidEmail(email)) throw new HttpError(400, "Enter a valid email address.");
  try {
    assertPassword(password);
  } catch (error) {
    throw new HttpError(400, error.message);
  }
  return email;
}

function getPublicBaseUrl() {
  const configuredUrl = process.env.APP_BASE_URL
    || process.env.VERCEL_PROJECT_PRODUCTION_URL
    || process.env.VERCEL_URL;
  if (!configuredUrl) return `http://${HOST}:${PORT}`;
  return configuredUrl.startsWith("http") ? configuredUrl : `https://${configuredUrl}`;
}

function normalizeInstitutionType(value) {
  const type = String(value || "").trim().toLowerCase();
  if (!VALID_INSTITUTION_TYPES.has(type)) {
    throw new HttpError(400, "Choose a valid institution type: college, school, or hostel.");
  }
  return type;
}

function sanitizeLayoutConfig(payload) {
  const type = normalizeInstitutionType(payload?.type ?? "hostel");
  const floorsInput = Array.isArray(payload?.floors) ? payload.floors : [];
  const floors = floorsInput.map((floor, floorIndex) => {
    if (!floor || typeof floor !== "object") {
      throw new HttpError(400, `Floor ${floorIndex + 1} is invalid.`);
    }
    const name = String(floor.name || "").trim() || `Floor ${floorIndex + 1}`;
    const rooms = Array.isArray(floor.rooms) ? floor.rooms : [];
    return {
      name,
      rooms: rooms.map((room, roomIndex) => {
        if (!room || typeof room !== "object") {
          throw new HttpError(400, `Room ${roomIndex + 1} on ${name} is invalid.`);
        }
        const roomName = String(room.name || "").trim() || `Room ${roomIndex + 1}`;
        const capacity = Number.isFinite(Number(room.capacity)) && Number(room.capacity) > 0 ? Number(room.capacity) : 1;
        const sharing = String(room.sharing || room.bedSharing || "single").trim().toLowerCase();
        const validSharings = new Set(["single", "double", "triple", "quad", "shared"]);
        return {
          name: roomName,
          capacity,
          sharing: validSharings.has(sharing) ? sharing : "single"
        };
      })
    };
  });
  return { type, floors };
}

async function createSetupToken(database, userId) {
  const token = randomBytes(32).toString("base64url");
  const expiresAt = Date.now() + 24 * 60 * 60 * 1000;
  await database.prepare("DELETE FROM institution_setup_tokens WHERE user_id = ?").run(userId);
  await database.prepare(`
    INSERT INTO institution_setup_tokens (token_hash, user_id, expires_at)
    VALUES (?, ?, ?)
  `).run(hashSessionToken(token), userId, expiresAt);
  return { token, expiresAt };
}

function createLoginHandler(database, limits, role) {
  return async (request, response) => {
    ensureSameOrigin(request);
    const retryAfter = consumeRateLimit(limits, request, `${role}-login`, LOGIN_ATTEMPTS);
    if (retryAfter) {
      sendJson(response, 429, { error: "Too many sign-in attempts. Try again later." }, { "Retry-After": String(retryAfter) });
      return;
    }

    const body = await readJson(request);
    const email = normalizeEmail(body.email);
    const password = typeof body.password === "string" ? body.password : "";
    const user = isValidEmail(email)
      ? await database.prepare(`
          SELECT users.id, users.email, users.password_hash, users.role, users.institution_id,
                 users.email_verified, institutions.is_active AS institution_is_active
          FROM users
          LEFT JOIN institutions ON institutions.id = users.institution_id
          WHERE LOWER(users.email) = LOWER(?)
        `).get(email)
      : null;
    const validPassword = await verifyPassword(password, user?.password_hash || dummyPasswordHash);

    if (!user || user.role !== role || !validPassword) {
      sendJson(response, 401, { error: "Email or password is incorrect." });
      return;
    }
    if (role === "institution" && !user.email_verified) {
      sendJson(response, 403, { error: "This account still needs its initial password. Ask the CampusKavach owner for a setup link." });
      return;
    }
    if (role === "institution" && user.institution_is_active !== 1) {
      sendJson(response, 403, { error: "This institution is inactive. Contact CampusKavach support." });
      return;
    }

    await issueSession(database, response, {
      role: user.role,
      userId: user.id,
      institutionId: user.institution_id
    });
    sendJson(response, 200, { authenticated: true, role: user.role, email: user.email });
  };
}

export function createBackendServer({
  databasePath,
  database: providedDatabase,
  recordKey: providedRecordKey,
  esslWebhookToken = process.env.ESSL_WEBHOOK_TOKEN,
  bleGatewayToken = process.env.BLE_GATEWAY_TOKEN,
  sendSetupEmail: setupEmailSender,
  runBackgroundJobs = true
} = {}) {
  const database = providedDatabase || createApplicationDatabase(databasePath);
  const recordKey = providedRecordKey || loadRecordKey();
  const sendSetupEmail = setupEmailSender || sendInstitutionSetupEmail;
  const databaseReady = Promise.resolve(database.ready).then(() => backfillGuardianLinks(database, recordKey));
  const limits = new Map();
  const runAttendanceAlerts = () => {
    databaseReady.then(() => processAttendanceAlerts(database))
      .catch((error) => console.error("Attendance alert worker failed:", error.message));
  };
  const attendanceAlertTimer = runBackgroundJobs ? setInterval(runAttendanceAlerts, 30 * 1000) : null;
  attendanceAlertTimer?.unref();
  let feeReminderWorkerRunning = false;
  const runFeeReminderWorker = () => {
    if (feeReminderWorkerRunning) return;
    feeReminderWorkerRunning = true;
    databaseReady.then(() => processFeeReminders(database))
      .catch((error) => console.error("Fee reminder worker failed:", error.message))
      .finally(() => { feeReminderWorkerRunning = false; });
  };
  const feeReminderTimer = runBackgroundJobs ? setInterval(runFeeReminderWorker, 30 * 1000) : null;
  feeReminderTimer?.unref();
  if (runBackgroundJobs) runFeeReminderWorker();

  const server = createServer(async (request, response) => {
    addSecurityHeaders(response);
    try {
      await databaseReady;
      const url = new URL(request.url || "/", "http://localhost");
      const route = `${request.method} ${url.pathname}`;

      if (route === "GET /api/health") {
        sendJson(response, 200, { status: "ok" });
        return;
      }

      if (route === "GET /api/auth/me") {
        const session = await findSession(database, request);
        if (!session) {
          sendJson(response, 401, { authenticated: false });
          return;
        }
        sendJson(response, 200, {
          authenticated: true,
          role: session.role,
          email: session.email || null,
          institutionId: session.institution_id || null,
          institutionName: session.institution_name || null,
          features: session.features
        });
        return;
      }

      if (route === "POST /api/auth/logout") {
        ensureSameOrigin(request);
        await readJson(request);
        const token = readCookies(request).get("ck_session");
        if (token) await database.prepare("DELETE FROM sessions WHERE token_hash = ?").run(hashSessionToken(token));
        clearSessionCookie(response);
        sendJson(response, 200, { authenticated: false });
        return;
      }

      if (route === "POST /api/auth/institution/login") {
        await createLoginHandler(database, limits, "institution")(request, response);
        return;
      }

      if (route === "POST /api/auth/owner/login") {
        await createLoginHandler(database, limits, "owner")(request, response);
        return;
      }

      const routeFeatures = requiredFeaturesForRoute(route);
      if (routeFeatures.length) {
        const featureSession = await findSession(database, request);
        const expectedRole = route.includes(" /api/parent/") ? "parent" : "institution";
        requireRole(featureSession, expectedRole);
        requireFeatures(featureSession, ...routeFeatures);
      }

      if (route === "GET /api/owner/dashboard") {
        const session = await findSession(database, request);
        requireRole(session, "owner");
        const counts = await database.prepare(`
          SELECT COUNT(*) AS total,
                 COALESCE(SUM(CASE WHEN is_active = 1 THEN 1 ELSE 0 END), 0) AS active,
                 COALESCE(SUM(CASE WHEN is_active = 0 THEN 1 ELSE 0 END), 0) AS inactive
          FROM institutions
        `).get();
        const institutions = await database.prepare(`
          SELECT institutions.id, institutions.name, institutions.institution_type, institutions.layout_config,
                 institutions.features_json, institutions.is_active, institutions.created_at, users.email AS admin_email,
                 users.email_verified
          FROM institutions
          LEFT JOIN users ON users.institution_id = institutions.id AND users.role = 'institution'
          ORDER BY institutions.created_at DESC, LOWER(institutions.name)
        `).all();
        sendJson(response, 200, {
          ownerEmail: session.email || null,
          counts,
          institutions: institutions.map(({ features_json: featuresJson, ...institution }) => ({
            ...institution,
            features: parseInstitutionFeatures(featuresJson)
          }))
        });
        return;
      }

      const ownerInstitutionLayoutRoute = route.match(/^GET \/api\/owner\/institutions\/([\da-f-]{36})\/layout$/i);
      if (ownerInstitutionLayoutRoute) {
        ensureSameOrigin(request);
        const session = await findSession(database, request);
        requireRole(session, "owner");
        const institutionId = ownerInstitutionLayoutRoute[1];
        const institution = await database.prepare("SELECT institution_type, layout_config FROM institutions WHERE id = ?").get(institutionId);
        if (!institution) throw new HttpError(404, "Institution not found.");
        let storedLayout = {};
        try {
          storedLayout = JSON.parse(institution.layout_config || "{}");
        } catch {
          storedLayout = {};
        }
        const layout = sanitizeLayoutConfig({
          type: institution.institution_type || storedLayout.type || "hostel",
          floors: Array.isArray(storedLayout.floors) ? storedLayout.floors : []
        });
        sendJson(response, 200, { type: layout.type, floors: layout.floors });
        return;
      }

      const ownerInstitutionLayoutWriteRoute = route.match(/^POST \/api\/owner\/institutions\/([\da-f-]{36})\/layout$/i);
      if (ownerInstitutionLayoutWriteRoute) {
        ensureSameOrigin(request);
        const session = await findSession(database, request);
        requireRole(session, "owner");
        const institutionId = ownerInstitutionLayoutWriteRoute[1];
        const body = await readJson(request);
        const layout = sanitizeLayoutConfig(body);
        const institution = await database.prepare("SELECT id FROM institutions WHERE id = ?").get(institutionId);
        if (!institution) throw new HttpError(404, "Institution not found.");
        await database.prepare("UPDATE institutions SET institution_type = ?, layout_config = ? WHERE id = ?")
          .run(layout.type, JSON.stringify(layout), institutionId);
        sendJson(response, 200, { ...layout, institutionId });
        return;
      }

      if (route === "GET /api/institution/layout") {
        const session = await findSession(database, request);
        requireRole(session, "institution");
        const institution = await database.prepare("SELECT institution_type, layout_config FROM institutions WHERE id = ?").get(session.institution_id);
        let storedLayout = {};
        try {
          storedLayout = JSON.parse(institution?.layout_config || "{}");
        } catch {
          storedLayout = {};
        }
        const layout = sanitizeLayoutConfig({
          type: institution?.institution_type || storedLayout.type || "hostel",
          floors: Array.isArray(storedLayout.floors) ? storedLayout.floors : []
        });
        sendJson(response, 200, {
          type: layout.type,
          floors: layout.floors
        });
        return;
      }

      if (route === "GET /api/institution/rooms/available") {
        const session = await findSession(database, request);
        requireRole(session, "institution");
        const excludedStudentId = String(url.searchParams.get("studentId") || "");
        sendJson(response, 200, await getAvailableHostelRooms(database, session.institution_id, excludedStudentId || null));
        return;
      }

      if (route === "GET /api/institution/rooms") {
        const session = await findSession(database, request);
        requireRole(session, "institution");
        sendJson(response, 200, await getInstitutionRoomDashboard(database, session.institution_id));
        return;
      }

      if (route === "GET /api/institution/classes") {
        const session = await findSession(database, request);
        requireRole(session, "institution");
        const classes = await database.prepare(`
          SELECT classes.id, classes.name,
                 sections.id AS section_id, sections.name AS section_name,
                 COUNT(students.id) AS student_count
          FROM classes
          LEFT JOIN sections ON sections.class_id = classes.id AND sections.institution_id = classes.institution_id
          LEFT JOIN students ON students.section_id = sections.id AND students.institution_id = classes.institution_id
            AND students.archived_at IS NULL
          WHERE classes.institution_id = ?
          GROUP BY classes.id, sections.id
          ORDER BY classes.name COLLATE NOCASE, sections.name COLLATE NOCASE
        `).all(session.institution_id);
        const grouped = new Map();
        for (const row of classes) {
          if (!grouped.has(row.id)) grouped.set(row.id, { id: row.id, name: row.name, sections: [] });
          if (row.section_id) grouped.get(row.id).sections.push({
            id: row.section_id,
            name: row.section_name,
            studentCount: row.student_count
          });
        }
        sendJson(response, 200, {
          timeZone: process.env.SCHOOL_TIME_ZONE || "Asia/Kolkata",
          classes: [...grouped.values()]
        });
        return;
      }

      if (route === "POST /api/institution/classes") {
        ensureSameOrigin(request);
        const session = await findSession(database, request);
        requireRole(session, "institution");
        const body = await readJson(request);
        const name = String(body.name || "").trim();
        if (name.length < 1 || name.length > 80) throw new HttpError(400, "Class name must be between 1 and 80 characters.");
        const id = randomUUID();
        try {
          await database.prepare("INSERT INTO classes (id, institution_id, name) VALUES (?, ?, ?)")
            .run(id, session.institution_id, name);
        } catch (error) {
          if (isUniqueConstraintError(error)) throw new HttpError(409, "That class already exists.");
          throw error;
        }
        sendJson(response, 201, { class: { id, name, sections: [] } });
        return;
      }

      const updateClassRoute = route.match(/^PATCH \/api\/institution\/classes\/([\da-f-]{36})$/i);
      if (updateClassRoute) {
        ensureSameOrigin(request);
        const session = await findSession(database, request);
        requireRole(session, "institution");
        const name = String((await readJson(request)).name || "").trim();
        if (name.length < 1 || name.length > 80) throw new HttpError(400, "Class name must be between 1 and 80 characters.");
        const existing = await database.prepare("SELECT id FROM classes WHERE id = ? AND institution_id = ?")
          .get(updateClassRoute[1], session.institution_id);
        if (!existing) throw new HttpError(404, "Class not found.");
        try {
          await database.prepare("UPDATE classes SET name = ? WHERE id = ? AND institution_id = ?")
            .run(name, updateClassRoute[1], session.institution_id);
        } catch (error) {
          if (isUniqueConstraintError(error)) throw new HttpError(409, "That class already exists.");
          throw error;
        }
        sendJson(response, 200, { class: { id: updateClassRoute[1], name } });
        return;
      }

      const deleteClassRoute = route.match(/^DELETE \/api\/institution\/classes\/([\da-f-]{36})$/i);
      if (deleteClassRoute) {
        ensureSameOrigin(request);
        const session = await findSession(database, request);
        requireRole(session, "institution");
        await database.transaction(async (transactionDatabase) => {
          const schoolClass = await transactionDatabase.prepare("SELECT id FROM classes WHERE id = ? AND institution_id = ?")
            .get(deleteClassRoute[1], session.institution_id);
          if (!schoolClass) throw new HttpError(404, "Class not found.");
          const referenced = await transactionDatabase.prepare(`
            SELECT id FROM students WHERE institution_id = ? AND class_id = ?
            UNION ALL
            SELECT id FROM student_enrollments WHERE institution_id = ? AND class_id = ?
            LIMIT 1
          `).get(session.institution_id, schoolClass.id, session.institution_id, schoolClass.id);
          if (referenced) throw new HttpError(409, "Students or preserved enrollment history still reference this class. Move students first; historical records are retained.");
          await transactionDatabase.prepare(`
            DELETE FROM timetable_periods
            WHERE institution_id = ? AND section_id IN (
              SELECT id FROM sections WHERE institution_id = ? AND class_id = ?
            )
          `).run(session.institution_id, session.institution_id, schoolClass.id);
          await transactionDatabase.prepare("DELETE FROM sections WHERE institution_id = ? AND class_id = ?")
            .run(session.institution_id, schoolClass.id);
          await transactionDatabase.prepare("DELETE FROM classes WHERE id = ? AND institution_id = ?")
            .run(schoolClass.id, session.institution_id);
        });
        sendJson(response, 200, { deleted: true });
        return;
      }

      const createSectionRoute = route.match(/^POST \/api\/institution\/classes\/([\da-f-]{36})\/sections$/i);
      if (createSectionRoute) {
        ensureSameOrigin(request);
        const session = await findSession(database, request);
        requireRole(session, "institution");
        const body = await readJson(request);
        const name = String(body.name || "").trim();
        if (name.length < 1 || name.length > 80) throw new HttpError(400, "Section name must be between 1 and 80 characters.");
        const schoolClass = await database.prepare("SELECT id FROM classes WHERE id = ? AND institution_id = ?")
          .get(createSectionRoute[1], session.institution_id);
        if (!schoolClass) throw new HttpError(404, "Class not found.");
        const id = randomUUID();
        try {
          await database.prepare("INSERT INTO sections (id, institution_id, class_id, name) VALUES (?, ?, ?, ?)")
            .run(id, session.institution_id, schoolClass.id, name);
        } catch (error) {
          if (isUniqueConstraintError(error)) throw new HttpError(409, "That section already exists in this class.");
          throw error;
        }
        sendJson(response, 201, { section: { id, classId: schoolClass.id, name, studentCount: 0 } });
        return;
      }

      const updateSectionRoute = route.match(/^PATCH \/api\/institution\/classes\/([\da-f-]{36})\/sections\/([\da-f-]{36})$/i);
      if (updateSectionRoute) {
        ensureSameOrigin(request);
        const session = await findSession(database, request);
        requireRole(session, "institution");
        const name = String((await readJson(request)).name || "").trim();
        if (name.length < 1 || name.length > 80) throw new HttpError(400, "Section name must be between 1 and 80 characters.");
        const section = await database.prepare("SELECT id FROM sections WHERE id = ? AND class_id = ? AND institution_id = ?")
          .get(updateSectionRoute[2], updateSectionRoute[1], session.institution_id);
        if (!section) throw new HttpError(404, "Section not found.");
        try {
          await database.prepare("UPDATE sections SET name = ? WHERE id = ? AND class_id = ? AND institution_id = ?")
            .run(name, section.id, updateSectionRoute[1], session.institution_id);
        } catch (error) {
          if (isUniqueConstraintError(error)) throw new HttpError(409, "That section already exists in this class.");
          throw error;
        }
        sendJson(response, 200, { section: { id: section.id, classId: updateSectionRoute[1], name } });
        return;
      }

      const deleteSectionRoute = route.match(/^DELETE \/api\/institution\/classes\/([\da-f-]{36})\/sections\/([\da-f-]{36})$/i);
      if (deleteSectionRoute) {
        ensureSameOrigin(request);
        const session = await findSession(database, request);
        requireRole(session, "institution");
        await database.transaction(async (transactionDatabase) => {
          const section = await transactionDatabase.prepare("SELECT id FROM sections WHERE id = ? AND class_id = ? AND institution_id = ?")
            .get(deleteSectionRoute[2], deleteSectionRoute[1], session.institution_id);
          if (!section) throw new HttpError(404, "Section not found.");
          const referenced = await transactionDatabase.prepare(`
            SELECT id FROM students WHERE institution_id = ? AND section_id = ?
            UNION ALL
            SELECT id FROM student_enrollments WHERE institution_id = ? AND section_id = ?
            LIMIT 1
          `).get(session.institution_id, section.id, session.institution_id, section.id);
          if (referenced) throw new HttpError(409, "Students or preserved enrollment history still reference this section. Move students first; historical records are retained.");
          await transactionDatabase.prepare("DELETE FROM timetable_periods WHERE institution_id = ? AND section_id = ?")
            .run(session.institution_id, section.id);
          await transactionDatabase.prepare("DELETE FROM sections WHERE id = ? AND class_id = ? AND institution_id = ?")
            .run(section.id, deleteSectionRoute[1], session.institution_id);
        });
        sendJson(response, 200, { deleted: true });
        return;
      }

      if (route === "GET /api/institution/zones") {
        const session = await findSession(database, request);
        requireRole(session, "institution");
        const zones = await database.prepare(`
          SELECT id, name, zone_type AS type
          FROM campus_zones
          WHERE institution_id = ? AND is_active = 1
          ORDER BY name COLLATE NOCASE
        `).all(session.institution_id);
        sendJson(response, 200, { zones });
        return;
      }

      if (route === "POST /api/institution/zones") {
        ensureSameOrigin(request);
        const session = await findSession(database, request);
        requireRole(session, "institution");
        const body = await readJson(request);
        const name = String(body.name || "").trim();
        const type = String(body.type || "").trim().toLowerCase();
        if (name.length < 1 || name.length > 100) throw new HttpError(400, "Zone name must be between 1 and 100 characters.");
        if (!VALID_ZONE_TYPES.has(type)) {
          throw new HttpError(400, "Choose a valid zone type.");
        }
        const id = randomUUID();
        try {
          await database.prepare("INSERT INTO campus_zones (id, institution_id, name, zone_type) VALUES (?, ?, ?, ?)")
            .run(id, session.institution_id, name, type);
        } catch (error) {
          if (isUniqueConstraintError(error)) throw new HttpError(409, "That zone already exists.");
          throw error;
        }
        sendJson(response, 201, { zone: { id, name, type } });
        return;
      }

      const updateZoneRoute = route.match(/^PATCH \/api\/institution\/zones\/([\da-f-]{36})$/i);
      if (updateZoneRoute) {
        ensureSameOrigin(request);
        const session = await findSession(database, request);
        requireRole(session, "institution");
        const body = await readJson(request);
        const name = String(body.name || "").trim();
        const type = String(body.type || "").trim().toLowerCase();
        if (name.length < 1 || name.length > 100) throw new HttpError(400, "Zone name must be between 1 and 100 characters.");
        if (!VALID_ZONE_TYPES.has(type)) throw new HttpError(400, "Choose a valid zone type.");
        const existing = await database.prepare("SELECT id FROM campus_zones WHERE id = ? AND institution_id = ? AND is_active = 1")
          .get(updateZoneRoute[1], session.institution_id);
        if (!existing) throw new HttpError(404, "Zone not found.");
        try {
          await database.prepare("UPDATE campus_zones SET name = ?, zone_type = ? WHERE id = ? AND institution_id = ? AND is_active = 1")
            .run(name, type, updateZoneRoute[1], session.institution_id);
        } catch (error) {
          if (isUniqueConstraintError(error)) throw new HttpError(409, "That zone already exists.");
          throw error;
        }
        sendJson(response, 200, { zone: { id: updateZoneRoute[1], name, type } });
        return;
      }

      const deleteZoneRoute = route.match(/^DELETE \/api\/institution\/zones\/([\da-f-]{36})$/i);
      if (deleteZoneRoute) {
        ensureSameOrigin(request);
        const session = await findSession(database, request);
        requireRole(session, "institution");
        await database.transaction(async (transactionDatabase) => {
          const zone = await transactionDatabase.prepare("SELECT id FROM campus_zones WHERE id = ? AND institution_id = ? AND is_active = 1")
            .get(deleteZoneRoute[1], session.institution_id);
          if (!zone) throw new HttpError(404, "Zone not found.");
          const referenced = await transactionDatabase.prepare(`
            SELECT id FROM zone_events WHERE institution_id = ? AND zone_id = ?
            UNION ALL
            SELECT id FROM timetable_periods WHERE institution_id = ? AND zone_id = ?
            LIMIT 1
          `).get(session.institution_id, zone.id, session.institution_id, zone.id);
          if (referenced) throw new HttpError(409, "This zone has attendance history or is linked to a timetable. Remove those references before deleting it.");
          await transactionDatabase.prepare("DELETE FROM campus_zones WHERE id = ? AND institution_id = ? AND is_active = 1")
            .run(zone.id, session.institution_id);
        });
        sendJson(response, 200, { deleted: true });
        return;
      }

      if (route === "GET /api/institution/timetable") {
        const session = await findSession(database, request);
        requireRole(session, "institution");
        const periods = await database.prepare(`
          SELECT timetable_periods.id, timetable_periods.section_id AS sectionId,
                 sections.name AS sectionName, classes.name AS className,
                 timetable_periods.zone_id AS zoneId, campus_zones.name AS zoneName,
                 timetable_periods.subject, timetable_periods.teacher_name AS teacherName,
                 timetable_periods.day_of_week AS dayOfWeek, timetable_periods.starts_at AS startsAt,
                 timetable_periods.ends_at AS endsAt
          FROM timetable_periods
          JOIN sections ON sections.id = timetable_periods.section_id
          JOIN classes ON classes.id = sections.class_id
          LEFT JOIN campus_zones ON campus_zones.id = timetable_periods.zone_id
          WHERE timetable_periods.institution_id = ?
          ORDER BY timetable_periods.day_of_week, timetable_periods.starts_at, classes.name, sections.name
        `).all(session.institution_id);
        sendJson(response, 200, { periods });
        return;
      }

      if (route === "POST /api/institution/timetable") {
        ensureSameOrigin(request);
        const session = await findSession(database, request);
        requireRole(session, "institution");
        const period = normalizeTimetableInput(await readJson(request));
        await validateTimetableReferences(database, session.institution_id, period);
        await assertTimetablePeriodDoesNotOverlap(database, session.institution_id, period);
        const id = randomUUID();
        await database.prepare(`
          INSERT INTO timetable_periods
            (id, institution_id, section_id, zone_id, subject, teacher_name, day_of_week, starts_at, ends_at)
          VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        `).run(id, session.institution_id, period.sectionId, period.zoneId, period.subject, period.teacherName,
          period.dayOfWeek, period.startsAt, period.endsAt);
        sendJson(response, 201, { period: { id, ...period } });
        return;
      }

      const updateTimetableRoute = route.match(/^PATCH \/api\/institution\/timetable\/([\da-f-]{36})$/i);
      if (updateTimetableRoute) {
        ensureSameOrigin(request);
        const session = await findSession(database, request);
        requireRole(session, "institution");
        const period = normalizeTimetableInput(await readJson(request));
        const existing = await database.prepare("SELECT id FROM timetable_periods WHERE id = ? AND institution_id = ?")
          .get(updateTimetableRoute[1], session.institution_id);
        if (!existing) throw new HttpError(404, "Timetable period not found.");
        await validateTimetableReferences(database, session.institution_id, period);
        await assertTimetablePeriodDoesNotOverlap(database, session.institution_id, period, existing.id);
        await database.prepare(`
          UPDATE timetable_periods
          SET section_id = ?, zone_id = ?, subject = ?, teacher_name = ?, day_of_week = ?, starts_at = ?, ends_at = ?
          WHERE id = ? AND institution_id = ?
        `).run(period.sectionId, period.zoneId, period.subject, period.teacherName, period.dayOfWeek,
          period.startsAt, period.endsAt, existing.id, session.institution_id);
        sendJson(response, 200, { period: { id: existing.id, ...period } });
        return;
      }

      const deleteTimetableRoute = route.match(/^DELETE \/api\/institution\/timetable\/([\da-f-]{36})$/i);
      if (deleteTimetableRoute) {
        ensureSameOrigin(request);
        const session = await findSession(database, request);
        requireRole(session, "institution");
        const result = await database.prepare("DELETE FROM timetable_periods WHERE id = ? AND institution_id = ?")
          .run(deleteTimetableRoute[1], session.institution_id);
        if (!result.changes) throw new HttpError(404, "Timetable period not found.");
        sendJson(response, 200, { deleted: true });
        return;
      }

      if (route === "GET /api/institution/class-attendance") {
        const session = await findSession(database, request);
        requireRole(session, "institution");
        const date = String(url.searchParams.get("date")
          || dateInTimeZone(Date.now(), process.env.SCHOOL_TIME_ZONE || "Asia/Kolkata"));
        const parsedDate = new Date(`${date}T00:00:00Z`);
        if (!/^\d{4}-\d{2}-\d{2}$/.test(date) || !Number.isFinite(parsedDate.getTime()) || parsedDate.toISOString().slice(0, 10) !== date) {
          throw new HttpError(400, "Choose a valid school date in YYYY-MM-DD format.");
        }
        const dayOfWeek = new Date(`${date}T00:00:00Z`).getUTCDay();
        const periods = await database.prepare(`
          SELECT timetable_periods.id, timetable_periods.section_id AS sectionId,
                 sections.name AS sectionName, classes.name AS className,
                 timetable_periods.zone_id AS zoneId, campus_zones.name AS zoneName,
                 timetable_periods.subject, timetable_periods.teacher_name AS teacherName,
                 timetable_periods.starts_at AS startsAt, timetable_periods.ends_at AS endsAt
          FROM timetable_periods
          JOIN sections ON sections.id = timetable_periods.section_id
          JOIN classes ON classes.id = sections.class_id
          LEFT JOIN campus_zones ON campus_zones.id = timetable_periods.zone_id
          WHERE timetable_periods.institution_id = ? AND timetable_periods.day_of_week = ?
          ORDER BY timetable_periods.starts_at, classes.name, sections.name
        `).all(session.institution_id, dayOfWeek);
        const attendance = [];
        for (const period of periods) {
          const start = schoolTimestamp(date, period.startsAt);
          const end = schoolTimestamp(date, period.endsAt);
          if (!Number.isFinite(start) || !Number.isFinite(end)) throw new HttpError(500, "The school timezone or timetable time is invalid.");
          const students = await database.prepare(`
            SELECT DISTINCT students.id, students.name, students.student_id AS studentId
            FROM student_enrollments
            JOIN students ON students.id = student_enrollments.student_id
            WHERE student_enrollments.institution_id = ? AND student_enrollments.section_id = ?
              AND student_enrollments.started_at <= ?
              AND (student_enrollments.ended_at IS NULL OR student_enrollments.ended_at >= ?)
            ORDER BY LOWER(students.name)
          `).all(session.institution_id, period.sectionId, end, start);
          const zoneIds = (await database.prepare("SELECT id FROM campus_zones WHERE institution_id = ? AND zone_type = 'gate' AND is_active = 1")
            .all(session.institution_id)).map((zone) => zone.id);
          const roster = [];
          for (const student of students) {
            const leave = await database.prepare(`
              SELECT id FROM leave_requests
              WHERE institution_id = ? AND student_id = ? AND status = 'approved'
                AND starts_at < ? AND ends_at > ?
              LIMIT 1
            `).get(session.institution_id, student.id, end, start);
            let currentZoneId = null;
            const priorEvent = await database.prepare(`
              SELECT zone_id, event_type FROM zone_events
              WHERE institution_id = ? AND student_id = ? AND occurred_at <= ?
              ORDER BY occurred_at DESC, id DESC LIMIT 1
            `).get(session.institution_id, student.id, start);
            if (priorEvent?.event_type === "ENTER") currentZoneId = priorEvent.zone_id;
            let visitedClassZone = currentZoneId === period.zoneId && Boolean(period.zoneId);
            const events = await database.prepare(`
              SELECT zone_id, event_type FROM zone_events
              WHERE institution_id = ? AND student_id = ? AND occurred_at > ? AND occurred_at <= ?
              ORDER BY occurred_at, id
            `).all(session.institution_id, student.id, start, end);
            for (const event of events) {
              if (event.event_type === "ENTER") currentZoneId = event.zone_id;
              else if (currentZoneId === event.zone_id) currentZoneId = null;
              if (currentZoneId === period.zoneId && Boolean(period.zoneId)) visitedClassZone = true;
            }
            const gateEvent = zoneIds.length ? await database.prepare(`
              SELECT zone_events.event_type, zone_events.occurred_at
              FROM zone_events
              WHERE zone_events.institution_id = ? AND zone_events.student_id = ?
                AND zone_events.zone_id IN (${zoneIds.map(() => "?").join(",")})
                AND zone_events.occurred_at <= ?
              ORDER BY zone_events.occurred_at DESC, zone_events.id DESC LIMIT 1
            `).get(session.institution_id, student.id, ...zoneIds, end) : null;
            const status = leave
              ? "excused"
              : visitedClassZone
                ? "present"
                : gateEvent?.event_type === "ENTER"
                  ? "missed_class"
                  : gateEvent?.event_type === "EXIT"
                    ? "absent"
                    : "unverified";
            const latestZone = await database.prepare(`
              SELECT campus_zones.name FROM zone_events
              JOIN campus_zones ON campus_zones.id = zone_events.zone_id
              WHERE zone_events.institution_id = ? AND zone_events.student_id = ? AND zone_events.occurred_at <= ?
              ORDER BY zone_events.occurred_at DESC, zone_events.id DESC LIMIT 1
            `).get(session.institution_id, student.id, end);
            roster.push({ ...student, status, lastZone: latestZone?.name || null });
          }
          attendance.push({
            ...period,
            date,
            students: roster,
            counts: {
              present: roster.filter((student) => student.status === "present").length,
              missedClass: roster.filter((student) => student.status === "missed_class").length,
              absent: roster.filter((student) => student.status === "absent").length,
              excused: roster.filter((student) => student.status === "excused").length,
              unverified: roster.filter((student) => student.status === "unverified").length
            }
          });
        }
        sendJson(response, 200, { date, attendance });
        return;
      }

      const publicAdmissionsGet = route.match(/^GET \/api\/public\/admissions\/([\da-f-]{36})$/i);
      if (publicAdmissionsGet) {
        const institution = await database.prepare(`
          SELECT id, name, features_json, is_active FROM institutions WHERE id = ?
        `).get(publicAdmissionsGet[1]);
        if (!institution || !institution.is_active || !parseInstitutionFeatures(institution.features_json).schoolOperations) {
          throw new HttpError(404, "Admissions are not available for this institution.");
        }
        sendJson(response, 200, {
          institutionName: institution.name,
          academicYear: defaultAcademicYear()
        });
        return;
      }

      const publicAdmissionsPost = route.match(/^POST \/api\/public\/admissions\/([\da-f-]{36})$/i);
      if (publicAdmissionsPost) {
        ensureSameOrigin(request);
        const waitSeconds = consumeRateLimit(limits, request, "public-admissions", PARENT_ATTEMPTS);
        if (waitSeconds) {
          sendJson(response, 429, { error: "Too many applications from this connection. Try again later." }, {
            "Retry-After": String(waitSeconds)
          });
          return;
        }
        const institution = await database.prepare(`
          SELECT id, features_json, is_active FROM institutions WHERE id = ?
        `).get(publicAdmissionsPost[1]);
        if (!institution || !institution.is_active || !parseInstitutionFeatures(institution.features_json).schoolOperations) {
          throw new HttpError(404, "Admissions are not available for this institution.");
        }
        const body = await readJson(request);
        const application = normalizeAdmissionInput(body, recordKey);
        const savedApplication = await insertAdmissionApplication(database, {
          institutionId: institution.id,
          application,
          source: "public"
        });
        sendJson(response, 201, { application: {
          referenceNumber: savedApplication.referenceNumber,
          status: savedApplication.status
        } });
        return;
      }

      if (route === "GET /api/institution/admissions") {
        const session = await findSession(database, request);
        requireRole(session, "institution");
        const institution = await database.prepare("SELECT name FROM institutions WHERE id = ?")
          .get(session.institution_id);
        const applications = await database.prepare(`
          SELECT * FROM admission_applications
          WHERE institution_id = ?
          ORDER BY created_at DESC
          LIMIT 500
        `).all(session.institution_id);
        sendJson(response, 200, {
          institutionId: session.institution_id,
          institutionName: institution.name,
          academicYear: defaultAcademicYear(),
          features: session.features,
          applications: applications.map(serializeAdmission)
        });
        return;
      }

      if (route === "POST /api/institution/admissions") {
        ensureSameOrigin(request);
        const session = await findSession(database, request);
        requireRole(session, "institution");
        const application = normalizeAdmissionInput(await readJson(request), recordKey);
        const savedApplication = await insertAdmissionApplication(database, {
          institutionId: session.institution_id,
          application,
          source: "staff",
          createdBy: session.user_id
        });
        sendJson(response, 201, { application: savedApplication });
        return;
      }

      const admissionUpdateRoute = route.match(/^PATCH \/api\/institution\/admissions\/([\da-f-]{36})$/i);
      if (admissionUpdateRoute) {
        ensureSameOrigin(request);
        const session = await findSession(database, request);
        requireRole(session, "institution");
        const body = await readJson(request);
        const nextStatus = String(body.status || "").trim();
        if (!ADMISSION_STATUSES.has(nextStatus)) throw new HttpError(400, "Choose a valid application status.");
        const reviewNote = admissionText(body.reviewNote, "Review note", 1000);
        const current = await database.prepare(`
          SELECT status FROM admission_applications WHERE id = ? AND institution_id = ?
        `).get(admissionUpdateRoute[1], session.institution_id);
        if (!current) throw new HttpError(404, "Admission application not found.");
        if (nextStatus !== current.status && !ADMISSION_TRANSITIONS[current.status]?.has(nextStatus)) {
          throw new HttpError(409, `An application cannot move from ${current.status.replaceAll("_", " ")} to ${nextStatus.replaceAll("_", " ")}.`);
        }
        const result = await database.prepare(`
          UPDATE admission_applications
          SET status = ?, review_note = ?, reviewed_by = ?, reviewed_at = ?, updated_at = ?
          WHERE id = ? AND institution_id = ? AND status = ?
        `).run(nextStatus, reviewNote, session.user_id, Date.now(), Date.now(),
          admissionUpdateRoute[1], session.institution_id, current.status);
        if (!result.changes) throw new HttpError(409, "This application was updated by another staff member. Refresh and try again.");
        const updated = await database.prepare("SELECT * FROM admission_applications WHERE id = ? AND institution_id = ?")
          .get(admissionUpdateRoute[1], session.institution_id);
        sendJson(response, 200, { application: serializeAdmission(updated) });
        return;
      }

      const admissionEnrollRoute = route.match(/^POST \/api\/institution\/admissions\/([\da-f-]{36})\/enroll$/i);
      if (admissionEnrollRoute) {
        ensureSameOrigin(request);
        const session = await findSession(database, request);
        requireRole(session, "institution");
        const body = await readJson(request);
        const studentId = admissionText(body.studentId, "Student ID", 80, true);
        let joiningDate;
        let monthlyFeePaise;
        try {
          joiningDate = validateJoiningDate(body.joiningDate);
          monthlyFeePaise = parseMonthlyFeePaise(body.monthlyFee ?? "0");
        } catch (error) {
          throw new HttpError(400, error.message);
        }
        if (!session.features.feeManagement && monthlyFeePaise > 0) {
          throw new HttpError(403, "Fee management is not enabled for this institution.");
        }
        const enrolledStudentId = randomUUID();
        const timestamp = Date.now();
        try {
          await database.transaction(async (transactionDatabase) => {
            const application = await transactionDatabase.prepare(`
              SELECT * FROM admission_applications WHERE id = ? AND institution_id = ?
            `).get(admissionEnrollRoute[1], session.institution_id);
            if (!application) throw new HttpError(404, "Admission application not found.");
            if (application.status !== "accepted") {
              throw new HttpError(409, "Only an accepted application can be enrolled.");
            }
            if (application.enrolled_student_id) throw new HttpError(409, "This application has already been enrolled.");
            const { classId, sectionId } = await validateClassAssignment(
              transactionDatabase, session.institution_id, body.classId, body.sectionId
            );
            if (!classId || !sectionId) throw new HttpError(400, "Choose both a class and section for enrollment.");
            await transactionDatabase.prepare(`
              INSERT INTO students
                (id, institution_id, student_id, class_id, section_id, name, joining_date, monthly_fee_paise,
                 parent_name, parent_phone, reminder_consent, fee, status, outside_since)
              VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, 'Inside', NULL)
            `).run(
              enrolledStudentId,
              session.institution_id,
              studentId,
              classId,
              sectionId,
              application.student_name,
              joiningDate,
              monthlyFeePaise,
              application.guardian_name,
              application.guardian_mobile,
              formatRupees(monthlyFeePaise)
            );
            await transactionDatabase.prepare(`
              INSERT INTO student_enrollments (id, institution_id, student_id, class_id, section_id, started_at)
              VALUES (?, ?, ?, ?, ?, ?)
            `).run(randomUUID(), session.institution_id, enrolledStudentId, classId, sectionId, timestamp);
            await linkGuardianToStudent(transactionDatabase, {
              institutionId: session.institution_id,
              studentId: enrolledStudentId,
              name: application.student_name,
              externalStudentId: studentId,
              parentPhone: application.guardian_mobile
            }, recordKey);
            const result = await transactionDatabase.prepare(`
              UPDATE admission_applications
              SET status = 'enrolled', enrolled_student_id = ?, reviewed_by = ?, reviewed_at = ?, updated_at = ?
              WHERE id = ? AND institution_id = ? AND status = 'accepted' AND enrolled_student_id IS NULL
            `).run(enrolledStudentId, session.user_id, timestamp, timestamp,
              admissionEnrollRoute[1], session.institution_id);
            if (!result.changes) throw new HttpError(409, "This application was updated by another staff member. Refresh and try again.");
          });
        } catch (error) {
          if (isUniqueConstraintError(error)) throw new HttpError(409, "That student ID is already registered.");
          throw error;
        }
        const student = await database.prepare(`
          SELECT id, student_id, class_id, section_id, ble_tag_id, name, room, bed_number, joining_date, monthly_fee_paise,
                 parent_name, parent_phone, reminder_consent, fee, status, outside_since, archived_at
          FROM students WHERE id = ? AND institution_id = ?
        `).get(enrolledStudentId, session.institution_id);
        const application = await database.prepare("SELECT * FROM admission_applications WHERE id = ? AND institution_id = ?")
          .get(admissionEnrollRoute[1], session.institution_id);
        sendJson(response, 201, {
          student: normalizeStudentRow(student, session.features),
          application: serializeAdmission(application)
        });
        return;
      }

      if (route === "GET /api/institution/students") {
        const session = await findSession(database, request);
        requireRole(session, "institution");
        const includeArchived = url.searchParams.get("includeArchived") === "true";
        const classId = String(url.searchParams.get("classId") || "").trim();
        const sectionId = String(url.searchParams.get("sectionId") || "").trim();
        const unassignedOnly = url.searchParams.get("unassigned") === "true";
        if (unassignedOnly && (classId || sectionId)) throw new HttpError(400, "Choose either an assigned class or unassigned students.");
        if (!session.features.schoolOperations && (classId || sectionId || unassignedOnly)) {
          throw new HttpError(403, "School operations are not enabled for this institution.");
        }
        if (classId || sectionId) {
          await validateClassAssignment(database, session.institution_id, classId, sectionId);
        }
        const filters = ["institution_id = ?"];
        const parameters = [session.institution_id];
        if (!includeArchived) filters.push("archived_at IS NULL");
        if (unassignedOnly) filters.push("class_id IS NULL AND section_id IS NULL");
        if (classId) {
          filters.push("class_id = ?");
          parameters.push(classId);
        }
        if (sectionId) {
          filters.push("section_id = ?");
          parameters.push(sectionId);
        }
        const students = await database.prepare(`
          SELECT id, student_id, class_id, section_id, ble_tag_id, name, room, bed_number, joining_date, monthly_fee_paise,
                 parent_name, parent_phone, reminder_consent, fee, status, outside_since, archived_at
          FROM students WHERE ${filters.join(" AND ")}
          ORDER BY LOWER(name)
        `).all(...parameters);
        sendJson(response, 200, { students: students.map((student) => normalizeStudentRow(student, session.features)) });
        return;
      }

      if (route === "POST /api/institution/students") {
        ensureSameOrigin(request);
        const session = await findSession(database, request);
        requireRole(session, "institution");
        const body = await readJson(request);
        const studentId = String(body.studentId || "").trim();
        const name = String(body.name || "").trim();
        if (!studentId || !name) throw new HttpError(400, "Student name and student ID are required.");
        if (!session.features.schoolOperations && (body.classId || body.sectionId)) {
          throw new HttpError(403, "School operations are not enabled for this institution.");
        }
        const { classId, sectionId } = await validateClassAssignment(
          database, session.institution_id, body.classId, body.sectionId
        );
        const bleTagId = String(body.bleTagId || "").trim();
        if (bleTagId.length > 128) throw new HttpError(400, "BLE tag ID must be 128 characters or fewer.");
        if (!session.features.locationMonitoring && bleTagId) {
          throw new HttpError(403, "Location monitoring is not enabled for this institution.");
        }
        const room = String(body.room || "").trim();
        const bedNumber = body.bedNumber === null || body.bedNumber === undefined || body.bedNumber === ""
          ? null
          : Number(body.bedNumber);
        let joiningDate;
        let monthlyFeePaise;
        try {
          joiningDate = validateJoiningDate(body.joiningDate);
          monthlyFeePaise = parseMonthlyFeePaise(body.monthlyFee ?? body.fee ?? "0");
        } catch (error) {
          throw new HttpError(400, error.message);
        }
        if (!session.features.feeManagement && monthlyFeePaise > 0) {
          throw new HttpError(403, "Fee management is not enabled for this institution.");
        }
        if (!session.features.feeManagement && body.reminder) {
          throw new HttpError(403, "Fee management is not enabled for this institution.");
        }
        if (!session.features.hostelManagement && (room || bedNumber !== null)) {
          throw new HttpError(403, "Hostel management is not enabled for this institution.");
        }
        const parentPhone = String(body.parentPhone || "").trim();
        if (parentPhone) {
          fingerprintParentContact(parentPhone, recordKey);
          fingerprintParentRecord({ studentName: name, studentId, parentMobile: parentPhone }, recordKey);
        }
        await assertRoomAvailable(database, session.institution_id, room);
        await assertBedAvailable(database, session.institution_id, room, bedNumber);
        const id = /^[\da-f-]{36}$/i.test(String(body.id || "")) ? String(body.id) : randomUUID();
        const status = body.status === "Outside" ? "Outside" : "Inside";
        const outsideSince = status === "Outside" ? Date.now() : null;
        try {
          await database.transaction(async (transactionDatabase) => {
            await transactionDatabase.prepare(`
              INSERT INTO students
                (id, institution_id, student_id, class_id, section_id, ble_tag_id, name, room, bed_number, joining_date, monthly_fee_paise,
                 parent_name, parent_phone, reminder_consent, fee, status, outside_since)
              VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            `).run(
              id,
              session.institution_id,
              studentId,
              classId,
              sectionId,
              bleTagId || null,
              name,
              room,
              bedNumber,
              joiningDate,
              monthlyFeePaise,
              String(body.parentName || "").trim(),
              parentPhone,
              body.reminder ? 1 : 0,
              formatRupees(monthlyFeePaise),
              status,
              outsideSince
            );
            if (sectionId) {
              await transactionDatabase.prepare(`
                INSERT INTO student_enrollments (id, institution_id, student_id, class_id, section_id, started_at)
                VALUES (?, ?, ?, ?, ?, ?)
              `).run(randomUUID(), session.institution_id, id, classId, sectionId, Date.now());
            }
            await linkGuardianToStudent(transactionDatabase, {
              institutionId: session.institution_id,
              studentId: id,
              name,
              externalStudentId: studentId,
              parentPhone
            }, recordKey);
          });
        } catch (error) {
          if (isUniqueConstraintError(error)) throw new HttpError(409, "That student ID or BLE tag is already registered.");
          throw error;
        }
        const student = await database.prepare(`
          SELECT id, student_id, class_id, section_id, ble_tag_id, name, room, bed_number, joining_date, monthly_fee_paise,
                 parent_name, parent_phone, reminder_consent, fee, status, outside_since, archived_at
          FROM students WHERE id = ? AND institution_id = ?
        `).get(id, session.institution_id);
        sendJson(response, 201, { student: normalizeStudentRow(student, session.features) });
        return;
      }

      const studentUpdateRoute = route.match(/^PATCH \/api\/institution\/students\/([\da-f-]{36})$/i);
      if (studentUpdateRoute) {
        ensureSameOrigin(request);
        const session = await findSession(database, request);
        requireRole(session, "institution");
        const body = await readJson(request);
        const studentId = String(body.studentId || "").trim();
        const name = String(body.name || "").trim();
        if (!studentId || !name) throw new HttpError(400, "Student name and student ID are required.");
        const currentStudent = await database.prepare("SELECT room, bed_number, parent_phone, ble_tag_id, class_id, section_id, archived_at FROM students WHERE id = ? AND institution_id = ?")
          .get(studentUpdateRoute[1], session.institution_id);
        if (!currentStudent) throw new HttpError(404, "Student not found.");
        if (currentStudent.archived_at !== null && currentStudent.archived_at !== undefined) {
          throw new HttpError(409, "Restore this student before editing the record.");
        }
        if (!session.features.schoolOperations && (Object.hasOwn(body, "classId") || Object.hasOwn(body, "sectionId"))) {
          throw new HttpError(403, "School operations are not enabled for this institution.");
        }
        const room = Object.hasOwn(body, "room") ? String(body.room || "").trim() : currentStudent.room;
        const requestedBedNumber = Object.hasOwn(body, "bedNumber")
          ? body.bedNumber === null || body.bedNumber === "" ? null : Number(body.bedNumber)
          : currentStudent.bed_number;
        if (!session.features.hostelManagement
          && ((Object.hasOwn(body, "room") && room !== currentStudent.room)
            || (Object.hasOwn(body, "bedNumber") && requestedBedNumber !== currentStudent.bed_number))) {
          throw new HttpError(403, "Hostel management is not enabled for this institution.");
        }
        const { classId, sectionId } = await validateClassAssignment(
          database,
          session.institution_id,
          Object.hasOwn(body, "classId") ? body.classId : currentStudent.class_id,
          Object.hasOwn(body, "sectionId") ? body.sectionId : currentStudent.section_id
        );
        const bleTagId = Object.hasOwn(body, "bleTagId")
          ? String(body.bleTagId || "").trim()
          : currentStudent.ble_tag_id || "";
        if (bleTagId.length > 128) throw new HttpError(400, "BLE tag ID must be 128 characters or fewer.");
        if (!session.features.locationMonitoring
          && Object.hasOwn(body, "bleTagId")
          && bleTagId !== (currentStudent.ble_tag_id || "")) {
          throw new HttpError(403, "Location monitoring is not enabled for this institution.");
        }
        if (room !== currentStudent.room) await assertRoomAvailable(database, session.institution_id, room, studentUpdateRoute[1]);
        const bedNumber = Object.hasOwn(body, "bedNumber")
          ? requestedBedNumber
          : room === currentStudent.room ? currentStudent.bed_number : null;
        await assertBedAvailable(database, session.institution_id, room, bedNumber, studentUpdateRoute[1]);
        try {
          await database.transaction(async (transactionDatabase) => {
            const result = await transactionDatabase.prepare(`
              UPDATE students
              SET student_id = ?, class_id = ?, section_id = ?, ble_tag_id = ?, name = ?, room = ?, bed_number = ?, updated_at = CURRENT_TIMESTAMP
              WHERE id = ? AND institution_id = ? AND archived_at IS NULL
            `).run(
              studentId,
              classId,
              sectionId,
              bleTagId || null,
              name,
              room,
              bedNumber,
              studentUpdateRoute[1],
              session.institution_id
            );
            if (!result.changes) throw new HttpError(404, "Student not found.");
            if (classId !== currentStudent.class_id || sectionId !== currentStudent.section_id) {
              const activeEnrollment = await transactionDatabase.prepare(`
                SELECT started_at FROM student_enrollments
                WHERE student_id = ? AND ended_at IS NULL
              `).get(studentUpdateRoute[1]);
              const changedAt = Math.max(Date.now(), (activeEnrollment?.started_at ?? 0) + 1);
              await transactionDatabase.prepare(`
                UPDATE student_enrollments SET ended_at = ?
                WHERE student_id = ? AND ended_at IS NULL
              `).run(changedAt, studentUpdateRoute[1]);
              if (sectionId) {
                await transactionDatabase.prepare(`
                  INSERT INTO student_enrollments (id, institution_id, student_id, class_id, section_id, started_at)
                  VALUES (?, ?, ?, ?, ?, ?)
                `).run(randomUUID(), session.institution_id, studentUpdateRoute[1], classId, sectionId, changedAt);
              }
            }
            await linkGuardianToStudent(transactionDatabase, {
              institutionId: session.institution_id,
              studentId: studentUpdateRoute[1],
              name,
              externalStudentId: studentId,
              parentPhone: currentStudent.parent_phone
            }, recordKey);
          });
        } catch (error) {
          if (isUniqueConstraintError(error)) throw new HttpError(409, "That student ID or BLE tag is already registered.");
          throw error;
        }
        const student = await database.prepare(`
          SELECT id, student_id, class_id, section_id, ble_tag_id, name, room, bed_number, parent_name, parent_phone, reminder_consent, fee, status, outside_since, archived_at
          FROM students WHERE id = ? AND institution_id = ?
        `).get(studentUpdateRoute[1], session.institution_id);
        sendJson(response, 200, { student: normalizeStudentRow(student, session.features) });
        return;
      }

      if (route === "GET /api/institution/payments/students") {
        const session = await findSession(database, request);
        requireRole(session, "institution");
        const classId = String(url.searchParams.get("classId") || "").trim();
        const sectionId = String(url.searchParams.get("sectionId") || "").trim();
        if (!/^[\da-f-]{36}$/i.test(classId) || !/^[\da-f-]{36}$/i.test(sectionId)) {
          throw new HttpError(400, "Choose a valid class and section.");
        }
        const section = await database.prepare(`
          SELECT sections.id
          FROM sections
          JOIN classes ON classes.id = sections.class_id AND classes.institution_id = sections.institution_id
          WHERE classes.id = ? AND sections.id = ? AND sections.institution_id = ?
        `).get(classId, sectionId, session.institution_id);
        if (!section) throw new HttpError(404, "Class or section not found.");
        await createDueFeeCycles(database);
        const today = dateInTimeZone();
        const currentMonth = today.slice(0, 7);
        const students = await database.prepare(`
          SELECT students.id, students.name, students.student_id AS studentId,
                 students.parent_name AS parentName, students.monthly_fee_paise AS monthlyFeePaise,
                 students.joining_date AS joiningDate,
                 fee_cycles.id AS feeCycleId, fee_cycles.due_date AS dueDate,
                 fee_cycles.amount_paise AS dueAmountPaise, fee_cycles.status AS feeStatus,
                 (SELECT fee_responses.remark FROM fee_responses
                  WHERE fee_responses.fee_cycle_id = fee_cycles.id
                  ORDER BY fee_responses.updated_at DESC, fee_responses.id DESC LIMIT 1) AS parentRemark,
                 (SELECT fee_responses.expected_payment_date FROM fee_responses
                  WHERE fee_responses.fee_cycle_id = fee_cycles.id
                  ORDER BY fee_responses.updated_at DESC, fee_responses.id DESC LIMIT 1) AS expectedPaymentDate
          FROM students
          LEFT JOIN fee_cycles ON fee_cycles.student_id = students.id
            AND fee_cycles.institution_id = students.institution_id
            AND substr(fee_cycles.due_date, 1, 7) = ?
          WHERE students.institution_id = ? AND students.class_id = ?
            AND students.section_id = ? AND students.archived_at IS NULL
          ORDER BY LOWER(students.name), students.student_id
        `).all(currentMonth, session.institution_id, classId, sectionId);
        sendJson(response, 200, {
          currentMonth,
          today,
          students: students.map((student) => ({
            ...student,
            feeStatus: student.feeCycleId ? student.feeStatus : student.monthlyFeePaise > 0 ? "not_yet_due" : "no_fee"
          }))
        });
        return;
      }

      if (route === "GET /api/institution/payments") {
        const session = await findSession(database, request);
        requireRole(session, "institution");
        await createDueFeeCycles(database);
        const currentMonth = dateInTimeZone().slice(0, 7);
        const payments = (await database.prepare(`
          SELECT fee_cycles.id, fee_cycles.due_date AS dueDate,
                 fee_cycles.amount_paise AS amountPaise, fee_cycles.status,
                 fee_cycles.paid_at AS paidAt, fee_cycles.reminders_sent AS remindersSent,
                 fee_cycles.last_reminder_error AS reminderError,
                 students.name AS studentName, students.student_id AS studentId,
                 students.parent_name AS parentName, students.archived_at AS archivedAt,
                 classes.name AS className, sections.name AS sectionName,
                 (SELECT fee_responses.remark FROM fee_responses
                  WHERE fee_responses.fee_cycle_id = fee_cycles.id
                  ORDER BY fee_responses.updated_at DESC, fee_responses.id DESC LIMIT 1) AS parentRemark,
                 (SELECT fee_responses.expected_payment_date FROM fee_responses
                  WHERE fee_responses.fee_cycle_id = fee_cycles.id
                  ORDER BY fee_responses.updated_at DESC, fee_responses.id DESC LIMIT 1) AS expectedPaymentDate
          FROM fee_cycles
          JOIN students ON students.id = fee_cycles.student_id
          LEFT JOIN classes ON classes.id = students.class_id
          LEFT JOIN sections ON sections.id = students.section_id
          WHERE fee_cycles.institution_id = ?
          ORDER BY CASE fee_cycles.status WHEN 'pending' THEN 0 ELSE 1 END,
                   fee_cycles.due_date DESC, LOWER(students.name)
          LIMIT 500
        `).all(session.institution_id)).map((payment) => ({
          ...payment,
          amount: formatRupees(payment.amountPaise),
          paid: payment.status === "paid"
        }));
        const classSummary = await database.prepare(`
          SELECT classes.id AS classId, sections.id AS sectionId,
                 COALESCE(classes.name, 'Class unassigned') AS className,
                 COALESCE(sections.name, 'Section unassigned') AS sectionName,
                 COUNT(DISTINCT students.id) AS studentCount,
                 COUNT(DISTINCT fee_cycles.id) AS generatedDues,
                 COUNT(DISTINCT CASE WHEN fee_cycles.status = 'paid' THEN fee_cycles.id END) AS paidDues,
                 COUNT(DISTINCT CASE WHEN fee_cycles.status = 'pending' THEN fee_cycles.id END) AS unpaidDues,
                 COUNT(DISTINCT CASE WHEN fee_cycles.id IS NULL AND COALESCE(students.monthly_fee_paise, 0) > 0 THEN students.id END) AS notYetDueStudents,
                 COUNT(DISTINCT CASE WHEN COALESCE(students.monthly_fee_paise, 0) <= 0 THEN students.id END) AS noFeeStudents,
                 COALESCE(SUM(CASE WHEN fee_cycles.status = 'pending' THEN fee_cycles.amount_paise ELSE 0 END), 0) AS outstandingPaise
          FROM students
          LEFT JOIN classes ON classes.id = students.class_id
          LEFT JOIN sections ON sections.id = students.section_id
          LEFT JOIN fee_cycles ON fee_cycles.student_id = students.id
            AND fee_cycles.institution_id = students.institution_id
            AND substr(fee_cycles.due_date, 1, 7) = ?
          WHERE students.institution_id = ? AND students.archived_at IS NULL
          GROUP BY classes.name, sections.name
          ORDER BY classes.name, sections.name
        `).all(currentMonth, session.institution_id);
        sendJson(response, 200, {
          currentMonth,
          today: dateInTimeZone(),
          whatsappConfigured: getWhatsAppFeeConfig().configured,
          classSummary,
          payments
        });
        return;
      }

      const markPaymentRoute = route.match(/^POST \/api\/institution\/payments\/([\da-f-]{36})\/mark-paid$/i);
      if (markPaymentRoute) {
        ensureSameOrigin(request);
        const session = await findSession(database, request);
        requireRole(session, "institution");
        await readJson(request);
        const result = await database.prepare(`
          UPDATE fee_cycles SET status = 'paid', paid_at = ?, last_reminder_error = ''
          WHERE id = ? AND institution_id = ? AND status = 'pending'
        `).run(Date.now(), markPaymentRoute[1], session.institution_id);
        if (!result.changes) {
          const existing = await database.prepare("SELECT status FROM fee_cycles WHERE id = ? AND institution_id = ?")
            .get(markPaymentRoute[1], session.institution_id);
          if (!existing) throw new HttpError(404, "Fee cycle not found.");
          if (existing.status === "paid") throw new HttpError(409, "This fee cycle is already marked paid.");
        }
        sendJson(response, 200, { paid: true, paidAt: Date.now() });
        return;
      }

      const studentDeleteRoute = route.match(/^DELETE \/api\/institution\/students\/([\da-f-]{36})$/i);
      if (studentDeleteRoute) {
        ensureSameOrigin(request);
        const session = await findSession(database, request);
        requireRole(session, "institution");
        const student = await database.prepare("SELECT archived_at FROM students WHERE id = ? AND institution_id = ?")
          .get(studentDeleteRoute[1], session.institution_id);
        if (!student) throw new HttpError(404, "Student not found.");
        if (student.archived_at !== null && student.archived_at !== undefined) {
          sendJson(response, 200, { archived: true, archivedAt: student.archived_at });
          return;
        }
        const activeEnrollment = await database.prepare(`
          SELECT started_at FROM student_enrollments
          WHERE student_id = ? AND ended_at IS NULL
        `).get(studentDeleteRoute[1]);
        const archivedAt = Math.max(Date.now(), (activeEnrollment?.started_at ?? 0) + 1);
        await database.transaction(async (transactionDatabase) => {
          await transactionDatabase.prepare(`
            UPDATE students SET archived_at = ?, updated_at = CURRENT_TIMESTAMP
            WHERE id = ? AND institution_id = ? AND archived_at IS NULL
          `).run(archivedAt, studentDeleteRoute[1], session.institution_id);
          await transactionDatabase.prepare(`
            UPDATE student_enrollments SET ended_at = ?
            WHERE student_id = ? AND ended_at IS NULL
          `).run(archivedAt, studentDeleteRoute[1]);
        });
        sendJson(response, 200, { archived: true, archivedAt });
        return;
      }

      const studentRestoreRoute = route.match(/^POST \/api\/institution\/students\/([\da-f-]{36})\/restore$/i);
      if (studentRestoreRoute) {
        ensureSameOrigin(request);
        const session = await findSession(database, request);
        requireRole(session, "institution");
        const student = await database.prepare(`
          SELECT class_id, section_id, archived_at
          FROM students WHERE id = ? AND institution_id = ?
        `).get(studentRestoreRoute[1], session.institution_id);
        if (!student) throw new HttpError(404, "Student not found.");
        if (student.archived_at === null || student.archived_at === undefined) {
          sendJson(response, 200, { restored: true, alreadyActive: true });
          return;
        }
        const { classId, sectionId } = await validateClassAssignment(
          database, session.institution_id, student.class_id, student.section_id
        );
        const latestEnrollment = await database.prepare(`
          SELECT ended_at FROM student_enrollments
          WHERE student_id = ? ORDER BY ended_at DESC LIMIT 1
        `).get(studentRestoreRoute[1]);
        const startedAt = Math.max(Date.now(), (latestEnrollment?.ended_at ?? 0) + 1);
        try {
          await database.transaction(async (transactionDatabase) => {
            const result = await transactionDatabase.prepare(`
              UPDATE students
              SET archived_at = NULL, status = 'Inside', outside_since = NULL, updated_at = CURRENT_TIMESTAMP
              WHERE id = ? AND institution_id = ? AND archived_at IS NOT NULL
            `).run(studentRestoreRoute[1], session.institution_id);
            if (!result.changes) throw new HttpError(409, "This student is already active.");
            if (sectionId) {
              await transactionDatabase.prepare(`
                INSERT INTO student_enrollments (id, institution_id, student_id, class_id, section_id, started_at)
                VALUES (?, ?, ?, ?, ?, ?)
              `).run(randomUUID(), session.institution_id, studentRestoreRoute[1], classId, sectionId, startedAt);
            }
          });
        } catch (error) {
          if (isUniqueConstraintError(error)) {
            throw new HttpError(409, "This student's BLE tag or bed assignment is already in use. Resolve the conflict before restoring.");
          }
          throw error;
        }
        sendJson(response, 200, { restored: true, archivedAt: null });
        return;
      }

      if (route === "GET /api/institution/leave-requests") {
        const session = await findSession(database, request);
        requireRole(session, "institution");
        const requests = await database.prepare(`
          SELECT leave_requests.id, leave_requests.student_id AS studentId,
                 students.name AS studentName, students.student_id AS externalStudentId,
                 classes.name AS className, sections.name AS sectionName,
                 leave_requests.leave_type AS leaveType, leave_requests.starts_at AS startsAt,
                 leave_requests.ends_at AS endsAt, leave_requests.reason,
                 leave_requests.pickup_person AS pickupPerson, leave_requests.pickup_phone AS pickupPhone,
                 leave_requests.status, leave_requests.review_note AS reviewNote,
                 leave_requests.created_at AS createdAt, leave_requests.reviewed_at AS reviewedAt
          FROM leave_requests
          JOIN students ON students.id = leave_requests.student_id
          LEFT JOIN classes ON classes.id = students.class_id
          LEFT JOIN sections ON sections.id = students.section_id
          WHERE leave_requests.institution_id = ?
          ORDER BY (leave_requests.status = 'pending') DESC, leave_requests.starts_at DESC
          LIMIT 200
        `).all(session.institution_id);
        sendJson(response, 200, { requests });
        return;
      }

      const leaveReviewRoute = route.match(/^PATCH \/api\/institution\/leave-requests\/([\da-f-]{36})$/i);
      if (leaveReviewRoute) {
        ensureSameOrigin(request);
        const session = await findSession(database, request);
        requireRole(session, "institution");
        const body = await readJson(request);
        const status = String(body.status || "").toLowerCase();
        const reviewNote = String(body.reviewNote || "").trim();
        if (!["approved", "declined"].includes(status)) throw new HttpError(400, "Choose approved or declined.");
        if (reviewNote.length > 500) throw new HttpError(400, "Review notes must be 500 characters or fewer.");
        const result = await database.prepare(`
          UPDATE leave_requests
          SET status = ?, review_note = ?, reviewed_by = ?, reviewed_at = ?
          WHERE id = ? AND institution_id = ? AND status = 'pending'
        `).run(status, reviewNote, session.user_id, Date.now(), leaveReviewRoute[1], session.institution_id);
        if (!result.changes) throw new HttpError(404, "Pending leave request not found.");
        sendJson(response, 200, { reviewed: true, status });
        return;
      }

      if (route === "GET /api/institution/attendance/alerts") {
        const session = await findSession(database, request);
        requireRole(session, "institution");
        await processAttendanceAlerts(database);
        const alerts = await database.prepare(`
          SELECT attendance_alerts.id, attendance_alerts.alert_type AS type,
                 attendance_alerts.delivery_status AS deliveryStatus,
                 attendance_alerts.created_at AS createdAt,
                 attendance_alerts.acknowledged_at AS acknowledgedAt,
                 students.name AS studentName, students.student_id AS studentId,
                 students.parent_phone AS parentPhone
          FROM attendance_alerts
          JOIN students ON students.id = attendance_alerts.student_id
          WHERE attendance_alerts.institution_id = ?
          ORDER BY attendance_alerts.created_at DESC
          LIMIT 100
        `).all(session.institution_id);
        sendJson(response, 200, {
          alerts: alerts.filter((alert) =>
            (alert.type !== "warden_2h" || session.features.hostelManagement)
              && (alert.type !== "parent_4h" || session.features.parentPortal)
          )
        });
        return;
      }

      const acknowledgeAlertRoute = route.match(/^POST \/api\/institution\/attendance\/alerts\/([\da-f-]{36})\/acknowledge$/i);
      if (acknowledgeAlertRoute) {
        ensureSameOrigin(request);
        const session = await findSession(database, request);
        requireRole(session, "institution");
        requireFeatures(session, "hostelManagement");
        const result = await database.prepare(`
          UPDATE attendance_alerts SET acknowledged_at = ?
          WHERE id = ? AND institution_id = ? AND alert_type = 'warden_2h'
        `).run(Date.now(), acknowledgeAlertRoute[1], session.institution_id);
        if (!result.changes) throw new HttpError(404, "Warden alert not found.");
        sendJson(response, 200, { acknowledged: true });
        return;
      }

      if (route === "POST /api/integrations/ble/zones") {
        if (!bleGatewayToken) throw new HttpError(503, "The BLE gateway integration is not configured yet.");
        const authorization = request.headers.authorization || "";
        const providedToken = authorization.startsWith("Bearer ") ? authorization.slice(7) : "";
        if (!hasMatchingSecret(providedToken, bleGatewayToken)) throw new HttpError(401, "Invalid integration credentials.");
        const body = await readJson(request);
        const institutionId = String(body.institutionId || "").trim();
        const tagId = String(body.tagId || "").trim();
        const eventId = String(body.eventId || "").trim();
        const zoneId = String(body.zoneId || "").trim();
        const eventType = String(body.event || "").trim().toUpperCase();
        const occurredAt = typeof body.occurredAt === "number" ? body.occurredAt : Date.parse(body.occurredAt);
        if (!institutionId || !tagId || !eventId || eventId.length > 128 || !zoneId
          || !["ENTER", "EXIT"].includes(eventType) || !Number.isFinite(occurredAt)) {
          throw new HttpError(400, "Provide institutionId, tagId, eventId, zoneId, event (ENTER or EXIT), and a valid occurredAt timestamp.");
        }
        if (occurredAt > Date.now() + 5 * 60 * 1000) throw new HttpError(400, "Zone event timestamps cannot be in the future.");
        if (occurredAt < Date.now() - 7 * 24 * 60 * 60 * 1000) throw new HttpError(400, "Zone events older than 7 days cannot be accepted.");
        await requireInstitutionFeature(database, institutionId, "locationMonitoring");
        const [student, zone] = await Promise.all([
          database.prepare("SELECT id FROM students WHERE institution_id = ? AND archived_at IS NULL AND LOWER(ble_tag_id) = LOWER(?)")
            .get(institutionId, tagId),
          database.prepare("SELECT id, zone_type FROM campus_zones WHERE institution_id = ? AND id = ? AND is_active = 1")
            .get(institutionId, zoneId)
        ]);
        if (!student) throw new HttpError(404, "No registered student matches that BLE tag ID.");
        if (!zone) throw new HttpError(404, "No active zone matches that zone ID.");
        const eventRecordId = randomUUID();
        try {
          await database.prepare(`
            INSERT INTO zone_events (id, institution_id, student_id, zone_id, source_event_id, event_type, occurred_at)
            VALUES (?, ?, ?, ?, ?, ?, ?)
          `).run(eventRecordId, institutionId, student.id, zone.id, `ble-zone:${eventId}`, eventType, occurredAt);
        } catch (error) {
          if (isUniqueConstraintError(error)) {
            sendJson(response, 200, { accepted: true, duplicate: true });
            return;
          }
          throw error;
        }
        if (zone.zone_type === "gate") {
          const latestGateEvent = await database.prepare(`
            SELECT zone_events.id, zone_events.event_type
            FROM zone_events
            JOIN campus_zones ON campus_zones.id = zone_events.zone_id
            WHERE zone_events.institution_id = ? AND zone_events.student_id = ?
              AND campus_zones.zone_type = 'gate'
            ORDER BY zone_events.occurred_at DESC, zone_events.id DESC LIMIT 1
          `).get(institutionId, student.id);
          if (latestGateEvent?.id === eventRecordId) {
            if (eventType === "EXIT") {
              await database.prepare("UPDATE students SET status = 'Outside', outside_since = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?")
                .run(occurredAt, student.id);
            } else {
              await database.prepare("UPDATE students SET status = 'Inside', outside_since = NULL, updated_at = CURRENT_TIMESTAMP WHERE id = ?")
                .run(student.id);
            }
          }
        }
        sendJson(response, 202, { accepted: true, duplicate: false });
        return;
      }

      const attendanceIntegration = route === "POST /api/integrations/essl/events"
        ? { name: "ESSL", token: esslWebhookToken, lookupField: "studentId" }
        : route === "POST /api/integrations/ble/events"
          ? { name: "BLE gateway", token: bleGatewayToken, lookupField: "tagId" }
          : null;
      if (attendanceIntegration) {
        if (!attendanceIntegration.token) throw new HttpError(503, `The ${attendanceIntegration.name} integration is not configured yet.`);
        const authorization = request.headers.authorization || "";
        const providedToken = authorization.startsWith("Bearer ") ? authorization.slice(7) : "";
        if (!hasMatchingSecret(providedToken, attendanceIntegration.token)) throw new HttpError(401, "Invalid integration credentials.");
        const body = await readJson(request);
        const institutionId = String(body.institutionId || "").trim();
        const attendanceIdentifier = String(body[attendanceIntegration.lookupField] || "").trim();
        const sourceEventId = String(body.eventId || "").trim();
        const eventType = String(body.event || "").trim().toUpperCase();
        const occurredAt = typeof body.occurredAt === "number" ? body.occurredAt : Date.parse(body.occurredAt);
        if (!institutionId || !attendanceIdentifier || !sourceEventId || !["IN", "OUT"].includes(eventType) || !Number.isFinite(occurredAt)) {
          throw new HttpError(400, `Provide institutionId, ${attendanceIntegration.lookupField}, eventId, event (IN or OUT), and a valid occurredAt timestamp.`);
        }
        if (occurredAt > Date.now() + 5 * 60 * 1000) throw new HttpError(400, "Attendance timestamps cannot be in the future.");
        await requireInstitutionFeature(database, institutionId, "locationMonitoring");
        const student = attendanceIntegration.lookupField === "tagId"
          ? await database.prepare("SELECT id, status, outside_since FROM students WHERE institution_id = ? AND archived_at IS NULL AND LOWER(ble_tag_id) = LOWER(?)")
            .get(institutionId, attendanceIdentifier)
          : await database.prepare("SELECT id, status, outside_since FROM students WHERE institution_id = ? AND archived_at IS NULL AND student_id = ?")
            .get(institutionId, attendanceIdentifier);
        if (!student) throw new HttpError(404, `No registered student matches that ${attendanceIntegration.lookupField === "tagId" ? "BLE tag ID" : "ESSL student ID"}.`);
        const eventRecordId = randomUUID();
        try {
          await database.prepare(`
            INSERT INTO attendance_events (id, institution_id, student_id, source_event_id, event_type, occurred_at)
            VALUES (?, ?, ?, ?, ?, ?)
          `).run(
            eventRecordId,
            institutionId,
            student.id,
            attendanceIntegration.lookupField === "tagId" ? `ble:${sourceEventId}` : sourceEventId,
            eventType,
            occurredAt
          );
        } catch (error) {
          if (isUniqueConstraintError(error)) {
            sendJson(response, 200, { accepted: true, duplicate: true });
            return;
          }
          throw error;
        }
        const latestEvent = await database.prepare(`
          SELECT id FROM attendance_events WHERE student_id = ?
          ORDER BY occurred_at DESC, created_at DESC, id DESC LIMIT 1
        `).get(student.id);
        if (latestEvent.id === eventRecordId) {
          if (eventType === "OUT" && student.status !== "Outside") {
            await database.prepare("UPDATE students SET status = 'Outside', outside_since = ?, updated_at = CURRENT_TIMESTAMP WHERE id = ?")
              .run(occurredAt, student.id);
          } else if (eventType === "IN" && student.status === "Outside" && occurredAt >= student.outside_since) {
            await database.prepare("UPDATE students SET status = 'Inside', outside_since = NULL, updated_at = CURRENT_TIMESTAMP WHERE id = ?")
              .run(student.id);
          }
        }
        sendJson(response, 202, { accepted: true, duplicate: false });
        return;
      }

      if (route === "POST /api/institution/layout") {
        ensureSameOrigin(request);
        const session = await findSession(database, request);
        requireRole(session, "institution");
        throw new HttpError(403, "Only the owner can update institution layout settings.");
      }

      if (route === "POST /api/institution/request-reset") {
        ensureSameOrigin(request);
        const retryAfter = consumeRateLimit(limits, request, "institution-setup-email", 5);
        if (retryAfter) {
          sendJson(response, 429, { error: "Too many requests. Try again later." }, { "Retry-After": String(retryAfter) });
          return;
        }
        const body = await readJson(request);
        const email = normalizeEmail(body.email);
        if (!isValidEmail(email)) throw new HttpError(400, "Enter a valid email address.");
        const user = await database.prepare("SELECT id, institution_id, email FROM users WHERE LOWER(email) = LOWER(?) AND role = 'institution'").get(email);
        if (user) {
          try {
            const setup = await createSetupToken(database, user.id);
            const setupUrl = new URL("/institution-setup.html", getPublicBaseUrl());
            setupUrl.searchParams.set("token", setup.token);
            await sendSetupEmail({
              to: user.email,
              institutionName: (await database.prepare("SELECT name FROM institutions WHERE id = ?").get(user.institution_id))?.name || "your institution",
              setupUrl: setupUrl.toString()
            });
          } catch (error) {
            console.error("Institution password reset email delivery failed:", error.message);
          }
        }
        sendJson(response, 200, { resetRequested: true });
        return;
      }

      if (route === "POST /api/owner/institutions/register") {
        ensureSameOrigin(request);
        const session = await findSession(database, request);
        requireRole(session, "owner");
        const body = await readJson(request);
        const name = typeof body.name === "string" ? body.name.trim() : "";
        if (name.length < 2 || name.length > 120) throw new HttpError(400, "Institution name must be between 2 and 120 characters.");
        const email = validateEmailAndPassword(body.email, body.password);

        const institutionType = normalizeInstitutionType(body.type ?? "hostel");
        let features;
        try {
          features = normalizeInstitutionFeatures(body.features);
        } catch (error) {
          throw new HttpError(400, error.message);
        }
        const institutionId = randomUUID();
        const userId = randomUUID();
        const passwordHash = await hashPassword(body.password);

        try {
          await database.transaction(async (transactionDatabase) => {
            await transactionDatabase.prepare("INSERT INTO institutions (id, name, institution_type, layout_config, features_json, is_active) VALUES (?, ?, ?, '{}', ?, 1)")
              .run(institutionId, name, institutionType, JSON.stringify(features));
            await transactionDatabase.prepare(`
              INSERT INTO users (id, email, password_hash, role, institution_id, email_verified)
              VALUES (?, ?, ?, 'institution', ?, 1)
            `).run(userId, email, passwordHash, institutionId);
          });
        } catch (error) {
          if (error.code === "ERR_SQLITE_CONSTRAINT_UNIQUE") {
            throw new HttpError(409, "An account with that email already exists.");
          }
          throw error;
        }
        sendJson(response, 201, {
          institution: { id: institutionId, name, type: institutionType, features, isActive: true, adminEmail: email },
          credentialsSet: true,
        });
        return;
      }

      const resendInstitutionLinkRoute = route.match(/^POST \/api\/owner\/institutions\/([\da-f-]{36})\/resend-link$/i);
      if (resendInstitutionLinkRoute) {
        ensureSameOrigin(request);
        const session = await findSession(database, request);
        requireRole(session, "owner");
        const institutionId = resendInstitutionLinkRoute[1];
        const user = await database.prepare("SELECT id, email, institution_id FROM users WHERE institution_id = ? AND role = 'institution' ORDER BY created_at DESC LIMIT 1").get(institutionId);
        if (!user) throw new HttpError(404, "Institution admin not found.");
        if (!setupEmailSender && !isSmtpConfigured()) throw new HttpError(503, "Configure SMTP email delivery before sending password reset links.");
        const setup = await createSetupToken(database, user.id);
        const baseUrl = getPublicBaseUrl();
        const setupUrl = new URL("/institution-setup.html", baseUrl);
        setupUrl.searchParams.set("token", setup.token);
        try {
          await sendSetupEmail({
            to: user.email,
            institutionName: (await database.prepare("SELECT name FROM institutions WHERE id = ?").get(user.institution_id))?.name || "your institution",
            setupUrl: setupUrl.toString()
          });
        } catch (error) {
          console.error("Institution password reset email delivery failed:", error.message);
          throw new HttpError(502, "The password reset email could not be delivered. Check SMTP configuration and try again.");
        }
        sendJson(response, 200, {
          institutionId,
          email: user.email,
          emailSent: true,
          expiresAt: setup.expiresAt,
        });
        return;
      }

      if (route === "POST /api/auth/institution/activate") {
        ensureSameOrigin(request);
        const body = await readJson(request);
        const setupToken = typeof body.token === "string" ? body.token : "";
        if (!/^[A-Za-z0-9_-]{40,50}$/.test(setupToken)) throw new HttpError(400, "This password link is invalid or expired.");
        try {
          assertPassword(body.password);
        } catch (error) {
          throw new HttpError(400, error.message);
        }
        const passwordHash = await hashPassword(body.password);
        let activatedUser;
        try {
          activatedUser = await database.transaction(async (transactionDatabase) => {
            const user = await transactionDatabase.prepare(`
              SELECT users.id, users.email, users.institution_id, institutions.name AS institution_name
              FROM institution_setup_tokens
              JOIN users ON users.id = institution_setup_tokens.user_id
              JOIN institutions ON institutions.id = users.institution_id
              WHERE institution_setup_tokens.token_hash = ?
                AND institution_setup_tokens.used_at IS NULL
                AND institution_setup_tokens.expires_at > ?
                AND institutions.is_active = 1
            `).get(hashSessionToken(setupToken), Date.now());
            if (!user) throw new HttpError(400, "This password link is invalid, expired, or already used.");
            await transactionDatabase.prepare("UPDATE users SET password_hash = ?, email_verified = 1 WHERE id = ?")
              .run(passwordHash, user.id);
            await transactionDatabase.prepare("UPDATE institution_setup_tokens SET used_at = CURRENT_TIMESTAMP WHERE token_hash = ?")
              .run(hashSessionToken(setupToken));
            return user;
          });
        } catch (error) {
          throw error;
        }
        await issueSession(database, response, {
          role: "institution",
          userId: activatedUser.id,
          institutionId: activatedUser.institution_id
        });
        sendJson(response, 200, {
          activated: true,
          role: "institution",
          email: activatedUser.email,
          institutionName: activatedUser.institution_name
        });
        return;
      }

      const institutionStatusRoute = route.match(/^PATCH \/api\/owner\/institutions\/([\da-f-]{36})\/status$/i);
      if (institutionStatusRoute) {
        ensureSameOrigin(request);
        const session = await findSession(database, request);
        requireRole(session, "owner");
        const body = await readJson(request);
        if (typeof body.isActive !== "boolean") throw new HttpError(400, "Choose whether the institution should be active.");
        const institutionId = institutionStatusRoute[1];
        const result = await database.prepare("UPDATE institutions SET is_active = ? WHERE id = ?")
          .run(body.isActive ? 1 : 0, institutionId);
        if (!result.changes) throw new HttpError(404, "Institution not found.");
        if (!body.isActive) await database.prepare("DELETE FROM sessions WHERE institution_id = ?").run(institutionId);
        sendJson(response, 200, { id: institutionId, isActive: body.isActive });
        return;
      }

      if (route === "POST /api/owner/institutions") {
        ensureSameOrigin(request);
        const session = await findSession(database, request);
        requireRole(session, "owner");
        const body = await readJson(request);
        const name = typeof body.name === "string" ? body.name.trim() : "";
        if (name.length < 2 || name.length > 120) throw new HttpError(400, "Institution name must be between 2 and 120 characters.");
        const id = randomUUID();
        await database.prepare("INSERT INTO institutions (id, name) VALUES (?, ?)").run(id, name);
        sendJson(response, 201, { id, name });
        return;
      }

      const deleteInstitutionRoute = route.match(/^DELETE \/api\/owner\/institutions\/([\da-f-]{36})$/i);
      if (deleteInstitutionRoute) {
        ensureSameOrigin(request);
        const session = await findSession(database, request);
        requireRole(session, "owner");
        const result = await database.prepare("DELETE FROM institutions WHERE id = ?").run(deleteInstitutionRoute[1]);
        if (!result.changes) throw new HttpError(404, "Institution not found.");
        sendJson(response, 200, { deleted: true, institutionId: deleteInstitutionRoute[1] });
        return;
      }

      const staffRoute = route.match(/^POST \/api\/owner\/institutions\/([\da-f-]{36})\/staff$/i);
      if (staffRoute) {
        ensureSameOrigin(request);
        const session = await findSession(database, request);
        requireRole(session, "owner");
        const institutionId = staffRoute[1];
        const institution = await database.prepare("SELECT id FROM institutions WHERE id = ?").get(institutionId);
        if (!institution) throw new HttpError(404, "Institution not found.");
        const body = await readJson(request);
        const email = validateEmailAndPassword(body.email, body.password);
        const id = randomUUID();
        const passwordHash = await hashPassword(body.password);
        try {
          await database.prepare(`
            INSERT INTO users (id, email, password_hash, role, institution_id)
            VALUES (?, ?, ?, 'institution', ?)
          `).run(id, email, passwordHash, institutionId);
        } catch (error) {
          if (error.code === "ERR_SQLITE_CONSTRAINT_UNIQUE") throw new HttpError(409, "That email already has an account.");
          throw error;
        }
        sendJson(response, 201, { id, email, role: "institution", institutionId });
        return;
      }

      if (route === "POST /api/institution/parent-records") {
        ensureSameOrigin(request);
        const session = await findSession(database, request);
        requireRole(session, "institution");
        const body = await readJson(request);
        const matchFingerprint = fingerprintParentRecord(body, recordKey);
        const student = await database.prepare(`
          SELECT id, name, student_id AS studentId
          FROM students
          WHERE institution_id = ? AND archived_at IS NULL AND LOWER(student_id) = LOWER(?)
        `).get(session.institution_id, String(body.studentId || "").trim());
        const normalizeName = (value) => String(value || "").normalize("NFKC").trim().replace(/\s+/g, " ").toLowerCase();
        if (student && normalizeName(student.name) === normalizeName(body.studentName)) {
          await linkGuardianToStudent(database, {
            institutionId: session.institution_id,
            studentId: student.id,
            name: student.name,
            externalStudentId: student.studentId,
            parentPhone: String(body.parentMobile || "").trim()
          }, recordKey);
          sendJson(response, 200, { recorded: true, linked: true });
          return;
        }
        const result = await database.prepare(`
          INSERT OR IGNORE INTO parent_records (id, institution_id, match_fingerprint)
          VALUES (?, ?, ?)
        `).run(randomUUID(), session.institution_id, matchFingerprint);
        sendJson(response, result.changes ? 201 : 200, { recorded: true, linked: false });
        return;
      }

      if (route === "DELETE /api/institution/parent-records") {
        ensureSameOrigin(request);
        const session = await findSession(database, request);
        requireRole(session, "institution");
        const body = await readJson(request);
        const matchFingerprint = fingerprintParentRecord(body, recordKey);
        const parentRecord = await database.prepare("SELECT student_id FROM parent_records WHERE institution_id = ? AND match_fingerprint = ?")
          .get(session.institution_id, matchFingerprint);
        const result = await database.prepare(`
          DELETE FROM parent_records WHERE institution_id = ? AND match_fingerprint = ?
        `).run(session.institution_id, matchFingerprint);
        if (result.changes && parentRecord?.student_id) {
          await database.prepare("UPDATE students SET parent_contact_fingerprint = NULL WHERE id = ? AND institution_id = ?")
            .run(parentRecord.student_id, session.institution_id);
        }
        sendJson(response, 200, { removed: result.changes === 1 });
        return;
      }

      if (route === "GET /api/institution/permission-requests") {
        const session = await findSession(database, request);
        requireRole(session, "institution");
        const requests = await database.prepare(`
          SELECT permission_requests.id, permission_requests.requested_from AS requestedFrom,
                 permission_requests.requested_until AS requestedUntil, permission_requests.reason,
                 permission_requests.status, permission_requests.review_note AS reviewNote,
                 permission_requests.created_at AS createdAt, permission_requests.reviewed_at AS reviewedAt,
                 students.name AS studentName, students.student_id AS studentId,
                 parent_records.id AS parentRecordId
          FROM permission_requests
          JOIN students ON students.id = permission_requests.student_id
          JOIN parent_records ON parent_records.id = permission_requests.parent_record_id
          WHERE permission_requests.institution_id = ?
          ORDER BY (permission_requests.status = 'pending') DESC, permission_requests.created_at DESC
          LIMIT 100
        `).all(session.institution_id);
        sendJson(response, 200, { requests });
        return;
      }

      const permissionReviewRoute = route.match(/^PATCH \/api\/institution\/permission-requests\/([\da-f-]{36})$/i);
      if (permissionReviewRoute) {
        ensureSameOrigin(request);
        const session = await findSession(database, request);
        requireRole(session, "institution");
        const body = await readJson(request);
        const status = String(body.status || "").toLowerCase();
        if (!["approved", "declined"].includes(status)) throw new HttpError(400, "Choose approved or declined.");
        const result = await database.prepare(`
          UPDATE permission_requests
          SET status = ?, review_note = ?, reviewed_by = ?, reviewed_at = ?
          WHERE id = ? AND institution_id = ? AND status = 'pending'
        `).run(status, String(body.reviewNote || "").trim().slice(0, 500), session.user_id, Date.now(), permissionReviewRoute[1], session.institution_id);
        if (!result.changes) throw new HttpError(404, "Pending permission request not found.");
        sendJson(response, 200, { reviewed: true, status });
        return;
      }

      if (route === "POST /api/parent/verify") {
        ensureSameOrigin(request);
        const retryAfter = consumeRateLimit(limits, request, "parent-verify", PARENT_ATTEMPTS);
        if (retryAfter) {
          sendJson(response, 429, { error: "Too many verification attempts. Try again later." }, { "Retry-After": String(retryAfter) });
          return;
        }
        const body = await readJson(request);
        let matchFingerprint;
        try {
          matchFingerprint = fingerprintParentRecord(body, recordKey);
        } catch {
          sendJson(response, 401, { error: "We could not verify those details. Check them or contact your institution." });
          return;
        }
        const record = await database.prepare(`
          SELECT parent_records.id, parent_records.institution_id, institutions.name AS institution_name,
                 institutions.features_json
          FROM parent_records
          JOIN institutions ON institutions.id = parent_records.institution_id
          WHERE parent_records.match_fingerprint = ?
        `).get(matchFingerprint);
        if (!record) {
          sendJson(response, 401, { error: "We could not verify those details. Check them or contact your institution." });
          return;
        }
        requireFeatures({ features: parseInstitutionFeatures(record.features_json) }, "parentPortal");
        await issueSession(database, response, {
          role: "parent",
          parentRecordId: record.id,
          institutionId: record.institution_id
        });
        sendJson(response, 200, { verified: true, role: "parent", institutionName: record.institution_name });
        return;
      }

      if (route === "GET /api/parent/children") {
        const session = await findSession(database, request);
        requireRole(session, "parent");
        sendJson(response, 200, {
          institutionName: session.institution_name,
          features: session.features,
          children: await getParentChildren(database, session)
        });
        return;
      }

      if (route === "GET /api/parent/fees") {
        const session = await findSession(database, request);
        requireRole(session, "parent");
        await createDueFeeCycles(database);
        const childIds = (await getParentChildren(database, session)).map((child) => child.id);
        if (!childIds.length) {
          sendJson(response, 200, { fees: [] });
          return;
        }
        const fees = (await database.prepare(`
          SELECT fee_cycles.id AS feeCycleId, fee_cycles.student_id AS studentId,
                 students.name AS studentName, students.student_id AS externalStudentId,
                 classes.name AS className, sections.name AS sectionName,
                 fee_cycles.due_date AS dueDate, fee_cycles.amount_paise AS amountPaise,
                 (SELECT fee_responses.remark FROM fee_responses
                  WHERE fee_responses.fee_cycle_id = fee_cycles.id
                    AND fee_responses.parent_record_id = ?
                  ORDER BY fee_responses.updated_at DESC, fee_responses.id DESC LIMIT 1) AS parentRemark,
                 (SELECT fee_responses.expected_payment_date FROM fee_responses
                  WHERE fee_responses.fee_cycle_id = fee_cycles.id
                    AND fee_responses.parent_record_id = ?
                  ORDER BY fee_responses.updated_at DESC, fee_responses.id DESC LIMIT 1) AS expectedPaymentDate
          FROM fee_cycles
          JOIN students ON students.id = fee_cycles.student_id
          LEFT JOIN classes ON classes.id = students.class_id
          LEFT JOIN sections ON sections.id = students.section_id
          WHERE fee_cycles.institution_id = ? AND fee_cycles.status = 'pending'
            AND fee_cycles.student_id IN (${childIds.map(() => "?").join(",")})
          ORDER BY fee_cycles.due_date, LOWER(students.name)
          LIMIT 200
        `).all(session.parent_record_id, session.parent_record_id, session.institution_id, ...childIds)).map((fee) => ({
          ...fee,
          amount: formatRupees(fee.amountPaise)
        }));
        sendJson(response, 200, { fees });
        return;
      }

      if (route === "POST /api/parent/fee-responses") {
        ensureSameOrigin(request);
        const session = await findSession(database, request);
        requireRole(session, "parent");
        const body = await readJson(request);
        const studentId = String(body.studentId || "").trim();
        const feeCycleId = String(body.feeCycleId || "").trim();
        const remark = String(body.remark || "").trim();
        const expectedPaymentDate = String(body.expectedPaymentDate || "").trim() || null;
        const child = (await getParentChildren(database, session)).find((candidate) => candidate.id === studentId);
        if (!child) throw new HttpError(403, "You can only reply about fees for a linked child.");
        if (remark.length > 500) throw new HttpError(400, "Payment remarks must be 500 characters or fewer.");
        if (expectedPaymentDate) {
          const parsed = new Date(`${expectedPaymentDate}T00:00:00Z`);
          const today = dateInTimeZone(Date.now(), process.env.BILLING_TIME_ZONE || "Asia/Kolkata");
          const todayStart = Date.parse(`${today}T00:00:00Z`);
          if (!/^\d{4}-\d{2}-\d{2}$/.test(expectedPaymentDate)
            || !Number.isFinite(parsed.getTime())
            || parsed.toISOString().slice(0, 10) !== expectedPaymentDate
            || parsed.getTime() < todayStart
            || parsed.getTime() > todayStart + 366 * 24 * 60 * 60 * 1000) {
            throw new HttpError(400, "Expected payment date must be today or within the next year.");
          }
        }
        if (remark.length < 3 && !expectedPaymentDate) {
          throw new HttpError(400, "Enter a payment remark or an expected payment date.");
        }
        const feeCycle = await database.prepare(`
          SELECT id FROM fee_cycles
          WHERE id = ? AND student_id = ? AND institution_id = ? AND status = 'pending'
        `).get(feeCycleId, child.id, session.institution_id);
        if (!feeCycle) throw new HttpError(404, "Pending fee cycle not found.");
        const now = Date.now();
        await database.prepare(`
          INSERT INTO fee_responses
            (id, institution_id, student_id, parent_record_id, fee_cycle_id, remark,
             expected_payment_date, created_at, updated_at)
          VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        `).run(
          randomUUID(), session.institution_id, child.id, session.parent_record_id,
          feeCycle.id, remark, expectedPaymentDate, now, now
        );
        sendJson(response, 201, { saved: true, expectedPaymentDate });
        return;
      }

      if (route === "GET /api/parent/attendance-alerts") {
        const session = await findSession(database, request);
        requireRole(session, "parent");
        const childIds = (await getParentChildren(database, session)).map((child) => child.id);
        if (!childIds.length) {
          sendJson(response, 200, { alerts: [] });
          return;
        }
        const alerts = await database.prepare(`
          SELECT attendance_alerts.id, attendance_alerts.alert_type AS type,
                 attendance_alerts.episode_started_at AS episodeStartedAt,
                 attendance_alerts.created_at AS createdAt,
                 students.name AS studentName, students.student_id AS studentId
          FROM attendance_alerts
          JOIN students ON students.id = attendance_alerts.student_id
          WHERE attendance_alerts.institution_id = ?
            AND attendance_alerts.alert_type = 'parent_4h'
            AND attendance_alerts.student_id IN (${childIds.map(() => "?").join(",")})
          ORDER BY attendance_alerts.created_at DESC
          LIMIT 100
        `).all(session.institution_id, ...childIds);
        sendJson(response, 200, { alerts });
        return;
      }

      if (route === "GET /api/parent/locations") {
        const session = await findSession(database, request);
        requireRole(session, "parent");
        const children = await getParentChildren(database, session);
        const locations = [];
        for (const child of children) {
          const consent = await database.prepare(`
            SELECT granted FROM parent_location_consents
            WHERE parent_record_id = ? AND student_id = ?
          `).get(session.parent_record_id, child.id);
          if (consent?.granted !== 1) {
            locations.push({ studentId: child.id, consentGranted: false, location: null });
            continue;
          }
          const latest = await database.prepare(`
            SELECT campus_zones.name AS zoneName, campus_zones.zone_type AS zoneType,
                   zone_events.event_type AS eventType, zone_events.occurred_at AS occurredAt
            FROM zone_events
            JOIN campus_zones ON campus_zones.id = zone_events.zone_id
            WHERE zone_events.institution_id = ? AND zone_events.student_id = ?
            ORDER BY zone_events.occurred_at DESC, zone_events.id DESC LIMIT 1
          `).get(session.institution_id, child.id);
          locations.push({
            studentId: child.id,
            consentGranted: true,
            location: latest ? {
              zoneName: latest.zoneName,
              zoneType: latest.zoneType,
              eventType: latest.eventType,
              occurredAt: latest.occurredAt,
              isStale: Date.now() - latest.occurredAt > 30 * 60 * 1000
            } : null
          });
        }
        sendJson(response, 200, { locations });
        return;
      }

      if (route === "POST /api/parent/location-consent") {
        ensureSameOrigin(request);
        const session = await findSession(database, request);
        requireRole(session, "parent");
        const body = await readJson(request);
        const studentId = String(body.studentId || "").trim();
        if (typeof body.granted !== "boolean") throw new HttpError(400, "Choose whether to allow school-zone sharing for this child.");
        const child = (await getParentChildren(database, session)).find((candidate) => candidate.id === studentId);
        if (!child) throw new HttpError(403, "You can only manage location sharing for a linked child.");
        await database.prepare(`
          INSERT INTO parent_location_consents
            (id, institution_id, parent_record_id, student_id, granted, updated_at)
          VALUES (?, ?, ?, ?, ?, ?)
          ON CONFLICT (parent_record_id, student_id)
          DO UPDATE SET granted = excluded.granted, updated_at = excluded.updated_at
        `).run(randomUUID(), session.institution_id, session.parent_record_id, child.id, body.granted ? 1 : 0, Date.now());
        sendJson(response, 200, { studentId: child.id, granted: body.granted });
        return;
      }

      if (route === "GET /api/parent/leave-requests") {
        const session = await findSession(database, request);
        requireRole(session, "parent");
        const childIds = (await getParentChildren(database, session)).map((child) => child.id);
        if (!childIds.length) {
          sendJson(response, 200, { requests: [] });
          return;
        }
        const requests = await database.prepare(`
          SELECT leave_requests.id, leave_requests.student_id AS studentId,
                 students.name AS studentName, students.student_id AS externalStudentId,
                 leave_requests.leave_type AS leaveType, leave_requests.starts_at AS startsAt,
                 leave_requests.ends_at AS endsAt, leave_requests.reason,
                 leave_requests.pickup_person AS pickupPerson, leave_requests.pickup_phone AS pickupPhone,
                 leave_requests.status, leave_requests.review_note AS reviewNote,
                 leave_requests.created_at AS createdAt
          FROM leave_requests
          JOIN students ON students.id = leave_requests.student_id
          WHERE leave_requests.institution_id = ? AND leave_requests.student_id IN (${childIds.map(() => "?").join(",")})
          ORDER BY leave_requests.created_at DESC
          LIMIT 100
        `).all(session.institution_id, ...childIds);
        sendJson(response, 200, { requests });
        return;
      }

      if (route === "POST /api/parent/leave-requests") {
        ensureSameOrigin(request);
        const session = await findSession(database, request);
        requireRole(session, "parent");
        const body = await readJson(request);
        const studentId = String(body.studentId || "").trim();
        const student = (await getParentChildren(database, session)).find((child) => child.id === studentId);
        if (!student) throw new HttpError(403, "You can only request leave for a linked child.");
        const startsAt = typeof body.startsAt === "number" ? body.startsAt : Date.parse(body.startsAt);
        const endsAt = typeof body.endsAt === "number" ? body.endsAt : Date.parse(body.endsAt);
        const reason = String(body.reason || "").trim();
        const leaveType = String(body.leaveType || "personal").trim().toLowerCase();
        const pickupPerson = String(body.pickupPerson || "").trim();
        const pickupPhone = String(body.pickupPhone || "").trim();
        if (!Number.isFinite(startsAt) || !Number.isFinite(endsAt) || startsAt < Date.now() - 60_000 || endsAt <= startsAt) {
          throw new HttpError(400, "Choose a valid future leave start and end time.");
        }
        if (endsAt - startsAt > 30 * 24 * 60 * 60 * 1000) throw new HttpError(400, "A leave request cannot exceed 30 days.");
        if (reason.length < 5 || reason.length > 500) throw new HttpError(400, "Enter a reason between 5 and 500 characters.");
        if (!["personal", "medical", "family", "other"].includes(leaveType)) throw new HttpError(400, "Choose a valid leave type.");
        if (pickupPerson.length > 120 || pickupPhone.length > 30) throw new HttpError(400, "Pickup details are too long.");
        const id = randomUUID();
        await database.prepare(`
          INSERT INTO leave_requests
            (id, institution_id, student_id, parent_record_id, leave_type, starts_at, ends_at,
             reason, pickup_person, pickup_phone, created_at)
          VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        `).run(
          id, session.institution_id, student.id, session.parent_record_id, leaveType,
          startsAt, endsAt, reason, pickupPerson, pickupPhone, Date.now()
        );
        sendJson(response, 201, {
          request: { id, studentId: student.id, leaveType, startsAt, endsAt, reason, pickupPerson, pickupPhone, status: "pending" }
        });
        return;
      }

      if (route === "GET /api/parent/permission-requests") {
        const session = await findSession(database, request);
        requireRole(session, "parent");
        const childIds = (await getParentChildren(database, session)).map((child) => child.id);
        if (!childIds.length) {
          sendJson(response, 200, { requests: [] });
          return;
        }
        const requests = await database.prepare(`
          SELECT permission_requests.id, permission_requests.student_id AS studentId,
                 permission_requests.requested_from AS requestedFrom,
                 permission_requests.requested_until AS requestedUntil, permission_requests.reason,
                 permission_requests.status, permission_requests.review_note AS reviewNote,
                 permission_requests.created_at AS createdAt, students.name AS studentName
          FROM permission_requests
          JOIN students ON students.id = permission_requests.student_id
          WHERE permission_requests.institution_id = ? AND permission_requests.student_id IN (${childIds.map(() => "?").join(",")})
          ORDER BY permission_requests.created_at DESC
          LIMIT 100
        `).all(session.institution_id, ...childIds);
        sendJson(response, 200, { requests });
        return;
      }

      if (route === "POST /api/parent/permission-requests") {
        ensureSameOrigin(request);
        const session = await findSession(database, request);
        requireRole(session, "parent");
        const body = await readJson(request);
        const children = await getParentChildren(database, session);
        const student = children.find((child) => child.id === String(body.studentId || ""));
        if (!student) throw new HttpError(403, "You can only request permission for a linked child.");
        const requestedFrom = typeof body.requestedFrom === "number" ? body.requestedFrom : Date.parse(body.requestedFrom);
        const requestedUntil = typeof body.requestedUntil === "number" ? body.requestedUntil : Date.parse(body.requestedUntil);
        const reason = String(body.reason || "").trim();
        if (!Number.isFinite(requestedFrom) || !Number.isFinite(requestedUntil) || requestedFrom < Date.now() - 60_000 || requestedUntil <= requestedFrom) {
          throw new HttpError(400, "Choose a valid future start and end time.");
        }
        if (requestedUntil - requestedFrom > 7 * 24 * 60 * 60 * 1000) throw new HttpError(400, "A permission request cannot exceed 7 days.");
        if (reason.length < 5 || reason.length > 500) throw new HttpError(400, "Enter a reason between 5 and 500 characters.");
        const id = randomUUID();
        await database.prepare(`
          INSERT INTO permission_requests
            (id, institution_id, student_id, parent_record_id, requested_from, requested_until, reason, created_at)
          VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        `).run(id, session.institution_id, student.id, session.parent_record_id, requestedFrom, requestedUntil, reason, Date.now());
        sendJson(response, 201, { request: { id, studentId: student.id, requestedFrom, requestedUntil, reason, status: "pending" } });
        return;
      }

      if (request.method === "GET" && ["/institution-dashboard.html", "/institution-students.html", "/institution-admissions.html", "/institution-school.html", "/institution-payments.html", "/institution-rooms.html", "/institution-permissions.html", "/student-detail.html"].includes(url.pathname)) {
        const session = await findSession(database, request);
        if (!session || session.role !== "institution") {
          response.writeHead(302, {
            Location: "/institution-login.html",
            "Cache-Control": "no-store"
          });
          response.end();
          return;
        }
      }

      if (request.method === "GET" && url.pathname === "/owner-dashboard.html") {
        const session = await findSession(database, request);
        if (!session || session.role !== "owner") {
          response.writeHead(302, {
            Location: "/owner-login.html",
            "Cache-Control": "no-store"
          });
          response.end();
          return;
        }
      }

      if (request.method === "GET" && url.pathname === "/parent-dashboard.html") {
        const session = await findSession(database, request);
        if (!session || session.role !== "parent") {
          response.writeHead(302, { Location: "/parent-portal.html", "Cache-Control": "no-store" });
          response.end();
          return;
        }
      }

      if (request.method === "GET" && staticPages.has(url.pathname)) {
        const page = await readFile(path.join(projectRoot, staticPages.get(url.pathname)));
        response.writeHead(200, {
          "Content-Type": "text/html; charset=utf-8",
          "Cache-Control": "no-store, no-cache, must-revalidate, max-age=0",
          "Pragma": "no-cache",
          "Expires": "0"
        });
        response.end(page);
        return;
      }

      if (request.method === "GET" && staticAssets.has(url.pathname)) {
        const assetPath = staticAssets.get(url.pathname);
        const asset = await readFile(path.join(projectRoot, assetPath));
        response.writeHead(200, {
          "Content-Type": assetPath.endsWith(".css") ? "text/css; charset=utf-8" : "text/javascript; charset=utf-8",
          "Cache-Control": "no-store, no-cache, must-revalidate, max-age=0"
        });
        response.end(asset);
        return;
      }

      sendJson(response, 404, { error: "Not found." });
    } catch (error) {
      const statusCode = Number.isInteger(error.statusCode) ? error.statusCode : 500;
      if (statusCode >= 500) console.error("Backend request failed:", error.message);
      if (!response.headersSent) {
        sendJson(response, statusCode, { error: statusCode >= 500 ? "An unexpected server error occurred." : error.message });
      } else {
        response.destroy();
      }
    }
  });

  server.database = database;
  server.ready = databaseReady;
  server.runScheduledJobs = async () => {
    await databaseReady;
    await processAttendanceAlerts(database);
    return processFeeReminders(database);
  };
  server.closeDatabase = async () => {
    if (attendanceAlertTimer) clearInterval(attendanceAlertTimer);
    if (feeReminderTimer) clearInterval(feeReminderTimer);
    await database.close();
  };
  return server;
}

function startServer() {
  const server = createBackendServer();
  server.listen(PORT, HOST, () => {
    console.log(`CampusKavach backend ready at http://${HOST}:${PORT}`);
  });
  const shutdown = () => server.close(() => {
    server.closeDatabase().then(() => process.exit(0), (error) => {
      console.error("Database shutdown failed:", error.message);
      process.exit(1);
    });
  });
  process.on("SIGINT", shutdown);
  process.on("SIGTERM", shutdown);
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  startServer();
}
