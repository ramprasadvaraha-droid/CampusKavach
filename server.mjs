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
import { pruneExpiredLocationEvents } from "./lib/location-retention.mjs";
import {
  createFirebasePushSender,
  decryptPushToken,
  encryptPushToken,
  fingerprintPushToken,
  getFirebasePushConfig
} from "./lib/push-notifications.mjs";

const PORT = Number.parseInt(process.env.PORT || "3000", 10);
const HOST = process.env.HOST || "127.0.0.1";
const BODY_LIMIT = 16 * 1024;
const SESSION_SECONDS = 8 * 60 * 60;
const RATE_WINDOW_MS = 15 * 60 * 1000;
const READER_HEARTBEAT_TIMEOUT_MS = 5 * 60 * 1000;
const LOGIN_ATTEMPTS = 10;
const PARENT_ATTEMPTS = 8;
const projectRoot = path.dirname(fileURLToPath(import.meta.url));
const staticPages = new Map([
  ["/", "index.html"],
  ["/index.html", "index.html"],
  ["/features", "features.html"],
  ["/how-it-works", "how-it-works.html"],
  ["/pricing", "pricing.html"],
  ["/contact", "contact.html"],
  ["/login", "portal.html"],
  ["/features.html", "features.html"],
  ["/how-it-works.html", "how-it-works.html"],
  ["/pricing.html", "pricing.html"],
  ["/contact.html", "contact.html"],
  ["/portal.html", "portal.html"],
  ["/institution-login.html", "institution-login.html"],
  ["/institution-dashboard.html", "institution-dashboard.html"],
  ["/institution-students.html", "institution-students.html"],
  ["/institution-admissions.html", "institution-admissions.html"],
  ["/apply.html", "apply.html"],
  ["/institution-school.html", "institution-school.html"],
  ["/institution-transport.html", "institution-transport.html"],
  ["/institution-payments.html", "institution-payments.html"],
  ["/institution-rooms.html", "institution-rooms.html"],
  ["/institution-permissions.html", "institution-permissions.html"],
  ["/student-detail.html", "student-detail.html"],
  ["/institution-setup.html", "institution-setup.html"],
  ["/owner-password-reset.html", "owner-password-reset.html"],
  ["/teacher-login.html", "teacher-login.html"],
  ["/teacher-portal.html", "teacher-portal.html"],
  ["/owner-login.html", "owner-login.html"],
  ["/owner-dashboard.html", "owner-dashboard.html"],
  ["/parent-portal.html", "parent-portal.html"],
  ["/parent-dashboard.html", "parent-dashboard.html"]
]);
const staticAssets = new Map([
  ["/lib/student-csv.mjs", "lib/student-csv.mjs"],
  ["/lib/term-marks-csv.mjs", "lib/term-marks-csv.mjs"],
  ["/assets/admissions.js", "assets/admissions.js"],
  ["/assets/admission-application.js", "assets/admission-application.js"],
  ["/assets/push-notifications.js", "assets/push-notifications.js"],
  ["/assets/marketing-pages.css", "assets/marketing-pages.css"],
  ["/assets/site.css", "assets/site.css"],
  ["/assets/site.js", "assets/site.js"],
  ["/firebase-messaging-sw.js", "firebase-messaging-sw.js"]
]);
const VALID_INSTITUTION_TYPES = new Set(["college", "school", "hostel"]);
const PILOT_READINESS_GATES = [
  {
    key: "school-policy",
    title: "School policies approved",
    description: "Parent consent, location and backup retention, and emergency response procedures have school approval."
  },
  {
    key: "ble-hardware",
    title: "Classroom BLE pilot completed",
    description: "Real readers and tags were tested for entry/exit accuracy, heartbeats, and offline behavior."
  },
  {
    key: "staff-uat",
    title: "Teacher, admin, and parent UAT completed",
    description: "Attendance, sign-off, corrections, parent access, and consent were tested by their intended roles."
  }
];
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

function teacherSessionCookie(token, maxAge = SESSION_SECONDS) {
  const secure = process.env.NODE_ENV === "production" ? "; Secure" : "";
  return `ck_teacher_session=${token}; Path=/; HttpOnly; SameSite=Strict; Max-Age=${maxAge}${secure}`;
}

function appendSetCookie(response, value) {
  const current = response.getHeader("Set-Cookie");
  response.setHeader("Set-Cookie", current
    ? [...(Array.isArray(current) ? current : [current]), value]
    : [value]);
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
  appendSetCookie(response, teacherSessionCookie("", 0));
}

async function issueTeacherSession(database, response, teacher) {
  const token = randomBytes(32).toString("base64url");
  const expiresAt = Date.now() + SESSION_SECONDS * 1000;
  await database.prepare("DELETE FROM teacher_sessions WHERE expires_at <= ?").run(Date.now());
  await database.prepare(`
    INSERT INTO teacher_sessions (token_hash, teacher_id, institution_id, expires_at)
    VALUES (?, ?, ?, ?)
  `).run(hashSessionToken(token), teacher.id, teacher.institution_id, expiresAt);
  clearSessionCookie(response);
  appendSetCookie(response, teacherSessionCookie(token));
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

async function findTeacherSession(database, request) {
  const token = readCookies(request).get("ck_teacher_session");
  if (!token || !/^[A-Za-z0-9_-]{40,50}$/.test(token)) return null;
  const session = await database.prepare(`
    SELECT teacher_sessions.teacher_id, teacher_sessions.institution_id,
           institution_teachers.name AS teacher_name, teacher_accounts.email,
           institutions.name AS institution_name, institutions.is_active AS institution_is_active,
           institutions.features_json AS institution_features_json
    FROM teacher_sessions
    JOIN institution_teachers ON institution_teachers.id = teacher_sessions.teacher_id
      AND institution_teachers.institution_id = teacher_sessions.institution_id
    JOIN teacher_accounts ON teacher_accounts.teacher_id = institution_teachers.id
    JOIN institutions ON institutions.id = teacher_sessions.institution_id
    WHERE teacher_sessions.token_hash = ? AND teacher_sessions.expires_at > ?
  `).get(hashSessionToken(token), Date.now());
  if (!session) return null;
  if (session.institution_is_active !== 1) {
    await database.prepare("DELETE FROM teacher_sessions WHERE token_hash = ?").run(hashSessionToken(token));
    return null;
  }
  return {
    ...session,
    role: "teacher",
    features: parseInstitutionFeatures(session.institution_features_json)
  };
}

function requireRole(session, role) {
  if (!session || session.role !== role) throw new HttpError(401, "Sign in to continue.");
}

async function requireTeacherSession(database, request) {
  const session = await findTeacherSession(database, request);
  requireRole(session, "teacher");
  requireFeatures(session, "schoolOperations");
  return session;
}

async function getTeacherSections(database, session) {
  const [sections, assignments] = await Promise.all([
    database.prepare(`
      SELECT sections.id AS sectionId, classes.id AS classId,
             classes.name AS className, sections.name AS sectionName,
             COUNT(DISTINCT students.id) AS studentCount,
             CASE WHEN section_class_teachers.teacher_id = ? THEN 1 ELSE 0 END AS isClassTeacher
      FROM sections
      JOIN classes ON classes.id = sections.class_id AND classes.institution_id = sections.institution_id
      LEFT JOIN section_class_teachers ON section_class_teachers.section_id = sections.id
        AND section_class_teachers.institution_id = sections.institution_id
      LEFT JOIN students ON students.section_id = sections.id
        AND students.institution_id = sections.institution_id AND students.archived_at IS NULL
      WHERE sections.institution_id = ? AND sections.archived_at IS NULL
        AND (
          section_class_teachers.teacher_id = ?
          OR EXISTS (
            SELECT 1 FROM section_subject_teachers
            WHERE section_subject_teachers.section_id = sections.id
              AND section_subject_teachers.institution_id = sections.institution_id
              AND section_subject_teachers.teacher_id = ?
          )
        )
      GROUP BY sections.id, classes.id, section_class_teachers.teacher_id
      ORDER BY classes.name COLLATE NOCASE, sections.name COLLATE NOCASE
    `).all(session.teacher_id, session.institution_id, session.teacher_id, session.teacher_id),
    database.prepare(`
      SELECT section_id AS sectionId, subject
      FROM section_subject_teachers
      WHERE teacher_id = ? AND institution_id = ?
      ORDER BY LOWER(subject)
    `).all(session.teacher_id, session.institution_id)
  ]);
  const subjectsBySection = new Map();
  for (const assignment of assignments) {
    if (!subjectsBySection.has(assignment.sectionId)) subjectsBySection.set(assignment.sectionId, []);
    subjectsBySection.get(assignment.sectionId).push(assignment.subject);
  }
  return sections.map((section) => ({
    ...section,
    isClassTeacher: Boolean(section.isClassTeacher),
    assignedSubjects: subjectsBySection.get(section.sectionId) || []
  }));
}

async function getInstitutionClassOverview(database, session) {
  const attendanceDate = dateInTimeZone(Date.now(), process.env.SCHOOL_TIME_ZONE || "Asia/Kolkata");
  const billingDate = dateInTimeZone();
  const currentMonth = billingDate.slice(0, 7);
  if (session.features.feeManagement) await createDueFeeCycles(database);

  const [sections, studentGroups, attendance, fees, marks, termMarks] = await Promise.all([
    database.prepare(`
      SELECT classes.id AS class_id, classes.name AS class_name,
             sections.id AS section_id, sections.name AS section_name,
             sections.is_class_group AS is_class_group,
             COALESCE(section_teacher.name, class_teacher.name) AS teacher_name
      FROM classes
      LEFT JOIN sections ON sections.class_id = classes.id
        AND sections.institution_id = classes.institution_id
        AND sections.archived_at IS NULL
      LEFT JOIN section_class_teachers ON section_class_teachers.section_id = sections.id
        AND section_class_teachers.institution_id = classes.institution_id
      LEFT JOIN institution_teachers AS section_teacher ON section_teacher.id = section_class_teachers.teacher_id
        AND section_teacher.institution_id = classes.institution_id
      LEFT JOIN class_class_teachers ON class_class_teachers.class_id = classes.id
        AND class_class_teachers.institution_id = classes.institution_id
      LEFT JOIN institution_teachers AS class_teacher ON class_teacher.id = class_class_teachers.teacher_id
        AND class_teacher.institution_id = classes.institution_id
      WHERE classes.institution_id = ?
      ORDER BY classes.name COLLATE NOCASE, sections.name COLLATE NOCASE
    `).all(session.institution_id),
    database.prepare(`
      SELECT students.class_id, students.section_id,
             COALESCE(classes.name, 'Unassigned class') AS class_name,
             COALESCE(sections.name, '') AS section_name,
             COUNT(*) AS student_count
      FROM students
      LEFT JOIN classes ON classes.id = students.class_id
        AND classes.institution_id = students.institution_id
      LEFT JOIN sections ON sections.id = students.section_id
        AND sections.institution_id = students.institution_id
        AND sections.archived_at IS NULL
      WHERE students.institution_id = ? AND students.archived_at IS NULL
      GROUP BY students.class_id, students.section_id, classes.name, sections.name
    `).all(session.institution_id),
    database.prepare(`
      SELECT teacher_attendance_records.section_id,
             sections.class_id,
             COUNT(*) AS marked_count,
             SUM(CASE WHEN teacher_attendance_records.status = 'present' THEN 1 ELSE 0 END) AS present_count,
             SUM(CASE WHEN teacher_attendance_records.status = 'absent' THEN 1 ELSE 0 END) AS absent_count,
             SUM(CASE WHEN teacher_attendance_records.status = 'late' THEN 1 ELSE 0 END) AS late_count,
             SUM(CASE WHEN teacher_attendance_records.status = 'excused' THEN 1 ELSE 0 END) AS excused_count
      FROM teacher_attendance_records
      JOIN sections ON sections.id = teacher_attendance_records.section_id
        AND sections.institution_id = teacher_attendance_records.institution_id
        AND sections.archived_at IS NULL
      JOIN students ON students.id = teacher_attendance_records.student_id
        AND students.institution_id = teacher_attendance_records.institution_id
        AND students.section_id = teacher_attendance_records.section_id
        AND students.archived_at IS NULL
      WHERE teacher_attendance_records.institution_id = ?
        AND teacher_attendance_records.attendance_date = ?
      GROUP BY teacher_attendance_records.section_id
    `).all(session.institution_id, attendanceDate),
    session.features.feeManagement
      ? database.prepare(`
          SELECT students.class_id, students.section_id,
                 COUNT(DISTINCT CASE WHEN fee_cycles.status = 'pending' THEN fee_cycles.id END) AS outstanding_dues,
                 COUNT(DISTINCT CASE WHEN fee_cycles.status = 'pending' AND fee_cycles.due_date < ? THEN fee_cycles.id END) AS overdue_dues,
                 COUNT(DISTINCT CASE WHEN fee_cycles.status = 'paid' AND substr(fee_cycles.due_date, 1, 7) = ? THEN fee_cycles.id END) AS paid_this_month,
                 COUNT(DISTINCT CASE WHEN fee_cycles.status = 'pending' AND substr(fee_cycles.due_date, 1, 7) = ? THEN fee_cycles.id END) AS pending_this_month,
                 COALESCE(SUM(CASE WHEN fee_cycles.status = 'pending' THEN fee_cycles.amount_paise ELSE 0 END), 0) AS outstanding_paise
          FROM students
          LEFT JOIN fee_cycles ON fee_cycles.student_id = students.id
            AND fee_cycles.institution_id = students.institution_id
          WHERE students.institution_id = ? AND students.archived_at IS NULL
          GROUP BY students.class_id, students.section_id
        `).all(billingDate, currentMonth, currentMonth, session.institution_id)
      : Promise.resolve([]),
    database.prepare(`
      SELECT student_marks.class_id, student_marks.section_id,
             COUNT(*) AS scored_student_count,
             SUM(student_marks.assessment_count) AS scored_assessment_count,
             AVG(student_marks.average_score_percent) AS average_score_percent,
             MAX(student_marks.latest_assessment_date) AS latest_assessment_date
      FROM (
        SELECT students.class_id, students.section_id, students.id AS student_id,
               AVG(teacher_progress_records.score * 100.0 / teacher_progress_records.maximum_score) AS average_score_percent,
               COUNT(*) AS assessment_count,
               MAX(teacher_progress_records.assessment_date) AS latest_assessment_date
        FROM teacher_progress_records
        JOIN students ON students.id = teacher_progress_records.student_id
          AND students.institution_id = teacher_progress_records.institution_id
          AND students.section_id = teacher_progress_records.section_id
          AND students.archived_at IS NULL
        WHERE teacher_progress_records.institution_id = ?
          AND teacher_progress_records.score IS NOT NULL
          AND teacher_progress_records.maximum_score > 0
        GROUP BY students.class_id, students.section_id, students.id
      ) AS student_marks
      GROUP BY student_marks.class_id, student_marks.section_id
    `).all(session.institution_id),
    database.prepare(`
      WITH latest_terms AS (
        SELECT current_term.section_id, current_term.term, current_term.term_key,
               current_term.status, current_term.updated_at
        FROM teacher_terms AS current_term
        WHERE current_term.institution_id = ?
          AND NOT EXISTS (
            SELECT 1 FROM teacher_terms AS newer_term
            WHERE newer_term.institution_id = current_term.institution_id
              AND newer_term.section_id = current_term.section_id
              AND (
                newer_term.updated_at > current_term.updated_at
                OR (newer_term.updated_at = current_term.updated_at AND newer_term.term_key > current_term.term_key)
              )
          )
      ),
      subject_progress AS (
        SELECT teacher_term_subjects.section_id, teacher_term_subjects.term_key,
               teacher_term_subjects.subject_key,
               COUNT(DISTINCT students.id) AS active_student_count,
               COUNT(DISTINCT teacher_term_marks.student_id) AS resolved_student_count,
               COUNT(DISTINCT teacher_term_marks.maximum_score) AS maximum_variants,
               COUNT(DISTINCT teacher_term_marks.pass_mark) AS pass_variants
        FROM teacher_term_subjects
        LEFT JOIN students ON students.institution_id = teacher_term_subjects.institution_id
          AND students.section_id = teacher_term_subjects.section_id
          AND students.archived_at IS NULL
        LEFT JOIN teacher_term_marks ON teacher_term_marks.institution_id = teacher_term_subjects.institution_id
          AND teacher_term_marks.section_id = teacher_term_subjects.section_id
          AND teacher_term_marks.term_key = teacher_term_subjects.term_key
          AND teacher_term_marks.subject_key = teacher_term_subjects.subject_key
          AND teacher_term_marks.student_id = students.id
        WHERE teacher_term_subjects.institution_id = ?
        GROUP BY teacher_term_subjects.section_id, teacher_term_subjects.term_key, teacher_term_subjects.subject_key
      )
      SELECT latest_terms.section_id AS section_id,
             latest_terms.term AS term,
             latest_terms.status AS term_status,
             latest_terms.updated_at AS latest_updated_at,
             COUNT(subject_progress.subject_key) AS expected_subject_count,
             SUM(CASE
               WHEN subject_progress.active_student_count > 0
                 AND subject_progress.resolved_student_count = subject_progress.active_student_count
                 AND subject_progress.maximum_variants = 1
                 AND subject_progress.pass_variants = 1
               THEN 1 ELSE 0
             END) AS completed_subject_count
      FROM latest_terms
      LEFT JOIN subject_progress ON subject_progress.section_id = latest_terms.section_id
        AND subject_progress.term_key = latest_terms.term_key
      GROUP BY latest_terms.section_id, latest_terms.term, latest_terms.status, latest_terms.updated_at
    `).all(session.institution_id, session.institution_id)
  ]);

  const bySection = new Map();
  const getSummary = (classId, sectionId, className = "Unassigned class", sectionName = "Unassigned section") => {
    const key = `${classId || ""}\u0000${sectionId || ""}`;
    if (!bySection.has(key)) {
      bySection.set(key, {
        classId,
        className,
        sectionId,
        sectionName,
        teacherName: null,
        studentCount: 0,
        attendance: { marked: 0, present: 0, absent: 0, late: 0, excused: 0 },
        fees: session.features.feeManagement
          ? { outstandingDues: 0, overdueDues: 0, paidThisMonth: 0, pendingThisMonth: 0, outstandingPaise: 0 }
          : null,
        marks: { scoredStudents: 0, scoredAssessments: 0, averageScorePercent: null, latestAssessmentDate: null },
        termMarks: null
      });
    }
    return bySection.get(key);
  };
  const toCount = (value) => Number(value) || 0;

  for (const section of sections) {
    const summary = getSummary(section.class_id, section.section_id, section.class_name, section.section_name || "Unassigned section");
    summary.teacherName = section.teacher_name || null;
  }
  for (const group of studentGroups) {
    const summary = getSummary(group.class_id, group.section_id, group.class_name, group.section_name);
    summary.studentCount = toCount(group.student_count);
  }
  for (const row of attendance) {
    const summary = getSummary(row.class_id, row.section_id);
    summary.attendance = {
      marked: toCount(row.marked_count),
      present: toCount(row.present_count),
      absent: toCount(row.absent_count),
      late: toCount(row.late_count),
      excused: toCount(row.excused_count)
    };
  }
  for (const row of fees) {
    const summary = getSummary(row.class_id, row.section_id);
    summary.fees = {
      outstandingDues: toCount(row.outstanding_dues),
      overdueDues: toCount(row.overdue_dues),
      paidThisMonth: toCount(row.paid_this_month),
      pendingThisMonth: toCount(row.pending_this_month),
      outstandingPaise: toCount(row.outstanding_paise)
    };
  }
  for (const row of marks) {
    const summary = getSummary(row.class_id, row.section_id);
    summary.marks = {
      scoredStudents: toCount(row.scored_student_count),
      scoredAssessments: toCount(row.scored_assessment_count),
      averageScorePercent: row.average_score_percent === null ? null : Number(row.average_score_percent),
      latestAssessmentDate: row.latest_assessment_date || null
    };
  }
  for (const row of termMarks) {
    const summary = [...bySection.values()].find((section) => section.sectionId === row.section_id);
    if (!summary) continue;
    const expectedSubjects = toCount(row.expected_subject_count);
    const completedSubjects = toCount(row.completed_subject_count);
    summary.termMarks = {
      term: row.term,
      status: row.term_status,
      expectedSubjects,
      completedSubjects,
      allSubjectsComplete: expectedSubjects > 0 && completedSubjects === expectedSubjects && summary.studentCount > 0
    };
  }

  const classOverview = [...bySection.values()].sort((first, second) => (
    first.className.localeCompare(second.className, undefined, { numeric: true })
      || first.sectionName.localeCompare(second.sectionName, undefined, { numeric: true })
  ));
  return { attendanceDate, billingDate, currentMonth, feeManagementEnabled: Boolean(session.features.feeManagement), sections: classOverview };
}

async function requireAssignedTeacherSection(database, session, sectionId) {
  const section = await database.prepare(`
    SELECT sections.id AS sectionId, sections.institution_id AS institutionId,
           classes.name AS className, sections.name AS sectionName
    FROM section_class_teachers
    JOIN sections ON sections.id = section_class_teachers.section_id
      AND sections.institution_id = section_class_teachers.institution_id
    JOIN classes ON classes.id = sections.class_id AND classes.institution_id = sections.institution_id
    WHERE section_class_teachers.section_id = ?
      AND section_class_teachers.teacher_id = ?
      AND section_class_teachers.institution_id = ?
      AND sections.archived_at IS NULL
  `).get(sectionId, session.teacher_id, session.institution_id);
  if (!section) throw new HttpError(404, "Assigned section not found.");
  return section;
}

async function requireTeacherTermSection(database, session, sectionId) {
  const section = await database.prepare(`
    SELECT sections.id AS sectionId, sections.institution_id AS institutionId,
           classes.name AS className, sections.name AS sectionName,
           CASE WHEN EXISTS (
             SELECT 1 FROM section_class_teachers
             WHERE section_class_teachers.section_id = sections.id
               AND section_class_teachers.teacher_id = ?
               AND section_class_teachers.institution_id = sections.institution_id
           ) THEN 1 ELSE 0 END AS isClassTeacher
    FROM sections
    JOIN classes ON classes.id = sections.class_id AND classes.institution_id = sections.institution_id
    WHERE sections.id = ? AND sections.institution_id = ?
      AND sections.archived_at IS NULL
      AND (
        EXISTS (
          SELECT 1 FROM section_class_teachers
          WHERE section_class_teachers.section_id = sections.id
            AND section_class_teachers.teacher_id = ?
            AND section_class_teachers.institution_id = sections.institution_id
        )
        OR EXISTS (
          SELECT 1 FROM section_subject_teachers
          WHERE section_subject_teachers.section_id = sections.id
            AND section_subject_teachers.teacher_id = ?
            AND section_subject_teachers.institution_id = sections.institution_id
        )
      )
  `).get(session.teacher_id, sectionId, session.institution_id,
    session.teacher_id, session.teacher_id);
  if (!section) throw new HttpError(404, "Assigned section not found.");
  section.isClassTeacher = Boolean(section.isClassTeacher);
  return section;
}

async function getTeacherTermGradebook(database, session, sectionId, term) {
  const termKey = term.trim().toLowerCase();
  const [students, savedSubjects, scheduledSubjects, records, termStatus] = await Promise.all([
    database.prepare(`
      SELECT id, student_id AS externalStudentId, name AS studentName
      FROM students
      WHERE institution_id = ? AND section_id = ? AND archived_at IS NULL
      ORDER BY LOWER(name), LOWER(student_id)
    `).all(session.institution_id, sectionId),
    database.prepare(`
      SELECT subject
      FROM teacher_term_subjects
      WHERE institution_id = ? AND section_id = ? AND term_key = ?
      ORDER BY LOWER(subject)
    `).all(session.institution_id, sectionId, termKey),
    database.prepare(`
      SELECT DISTINCT TRIM(subject) AS subject
      FROM timetable_periods
      WHERE institution_id = ? AND section_id = ?
      ORDER BY LOWER(TRIM(subject))
    `).all(session.institution_id, sectionId),
    database.prepare(`
      SELECT teacher_term_marks.student_id AS studentId,
             teacher_term_marks.subject_key AS subjectKey,
             teacher_term_marks.score,
             teacher_term_marks.maximum_score AS maximumScore,
             teacher_term_marks.pass_mark AS passMark,
             teacher_term_marks.status,
             teacher_term_marks.remark
      FROM teacher_term_marks
      JOIN students ON students.id = teacher_term_marks.student_id
        AND students.institution_id = teacher_term_marks.institution_id
        AND students.section_id = teacher_term_marks.section_id
        AND students.archived_at IS NULL
      WHERE teacher_term_marks.institution_id = ?
        AND teacher_term_marks.section_id = ?
        AND teacher_term_marks.term_key = ?
    `).all(session.institution_id, sectionId, termKey),
    database.prepare(`
      SELECT status, locked_at AS lockedAt, lock_reason AS lockReason
      FROM teacher_terms
      WHERE institution_id = ? AND section_id = ? AND term_key = ?
    `).get(session.institution_id, sectionId, termKey)
  ]);
  const subjectsByKey = new Map();
  for (const row of savedSubjects.length ? savedSubjects : scheduledSubjects) {
    const subject = String(row.subject || "").trim();
    const subjectKey = subject.toLowerCase();
    if (subject && !subjectsByKey.has(subjectKey)) {
      subjectsByKey.set(subjectKey, { subject, subjectKey });
    }
  }
  const expectedSubjects = [...subjectsByKey.values()];
  const recordsBySubject = new Map();
  const recordsByStudent = new Map();
  for (const record of records) {
    if (!recordsBySubject.has(record.subjectKey)) recordsBySubject.set(record.subjectKey, []);
    recordsBySubject.get(record.subjectKey).push(record);
    if (!recordsByStudent.has(record.studentId)) recordsByStudent.set(record.studentId, new Map());
    recordsByStudent.get(record.studentId).set(record.subjectKey, record);
  }
  const subjectStates = expectedSubjects.map(({ subject, subjectKey }) => {
    const subjectRecords = recordsBySubject.get(subjectKey) || [];
    const firstRecord = subjectRecords[0] || null;
    const consistentMarks = firstRecord && subjectRecords.every((record) => (
      Number(record.maximumScore) === Number(firstRecord.maximumScore)
      && Number(record.passMark) === Number(firstRecord.passMark)
    ));
    return {
      subject,
      complete: students.length > 0 && subjectRecords.length === students.length && Boolean(consistentMarks),
      submittedStudentCount: subjectRecords.length,
      maximumScore: firstRecord ? Number(firstRecord.maximumScore) : null,
      passMark: firstRecord ? Number(firstRecord.passMark) : null
    };
  });
  const allSubjectsComplete = expectedSubjects.length > 0
    && students.length > 0
    && subjectStates.every((subject) => subject.complete);
  const studentResults = students.map((student) => {
    const studentRecords = recordsByStudent.get(student.id) || new Map();
    const subjectMarks = expectedSubjects.map(({ subject, subjectKey }) => {
      const record = studentRecords.get(subjectKey);
      return {
        subject,
        score: record && record.status !== "exempt" ? Number(record.score) : null,
        maximumScore: record ? Number(record.maximumScore) : null,
        passMark: record ? Number(record.passMark) : null,
        status: record ? record.status : "pending",
        remark: record?.remark || ""
      };
    });
    if (!allSubjectsComplete) {
      return {
        studentId: student.id,
        externalStudentId: student.externalStudentId,
        studentName: student.studentName,
        subjectMarks,
        totalScore: null,
        maximumScore: null,
        percentage: null,
        status: "pending",
        rank: null
      };
    }
    const includedMarks = subjectMarks.filter((mark) => mark.status !== "exempt");
    const totalScore = includedMarks.reduce((total, mark) => total + mark.score, 0);
    const maximumScore = includedMarks.reduce((total, mark) => total + mark.maximumScore, 0);
    const failed = subjectMarks.some((mark) => mark.status === "absent"
      || (mark.status === "scored" && mark.score < mark.passMark));
    const exempt = subjectMarks.some((mark) => mark.status === "exempt");
    return {
      studentId: student.id,
      externalStudentId: student.externalStudentId,
      studentName: student.studentName,
      subjectMarks,
      totalScore,
      maximumScore,
      percentage: maximumScore > 0 ? totalScore * 100 / maximumScore : null,
      status: failed ? "failed" : exempt ? "exempt" : "passed",
      rank: null
    };
  });
  if (allSubjectsComplete) {
    const passingStudents = studentResults
      .filter((student) => student.status === "passed")
      .sort((first, second) => second.totalScore - first.totalScore
        || first.studentName.localeCompare(second.studentName));
    let rank = 0;
    let previousScore = null;
    for (const student of passingStudents) {
      if (previousScore === null || student.totalScore !== previousScore) rank += 1;
      student.rank = rank;
      previousScore = student.totalScore;
    }
  }
  studentResults.sort((first, second) => (
    (first.rank ?? Number.POSITIVE_INFINITY) - (second.rank ?? Number.POSITIVE_INFINITY)
      || first.studentName.localeCompare(second.studentName)
  ));
  return {
    term: term.trim(),
    expectedSubjects: subjectStates,
    completedSubjectCount: subjectStates.filter((subject) => subject.complete).length,
    allSubjectsComplete,
    termStatus: {
      status: termStatus?.status || "draft",
      lockedAt: termStatus?.lockedAt || null,
      lockReason: termStatus?.lockReason || ""
    },
    studentCount: students.length,
    students: studentResults
  };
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
  if (path.startsWith("/api/parent/announcements")) return ["parentPortal", "schoolOperations"];
  if (path.startsWith("/api/parent/fees") || path.startsWith("/api/parent/fee-responses")) {
    return ["parentPortal", "feeManagement"];
  }
  if (path === "/api/parent/classroom-presence") {
    return ["parentPortal", "schoolOperations", "locationMonitoring"];
  }
  if (path.startsWith("/api/parent/transport")) return ["parentPortal", "schoolOperations"];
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
  if (path.startsWith("/api/institution/classes") || path === "/api/institution/class-overview"
    || path.startsWith("/api/institution/teachers")
    || path.startsWith("/api/institution/transport")
    || path.startsWith("/api/institution/notifications")
    || path.startsWith("/api/institution/pilot-readiness")
    || path.startsWith("/api/institution/attendance-registers")
    || path.startsWith("/api/institution/sections/")
    || path.startsWith("/api/institution/timetable")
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

function parseFiniteNumberInput(value) {
  if ((typeof value !== "number" && typeof value !== "string")
    || (typeof value === "string" && !value.trim())) return Number.NaN;
  return Number(value);
}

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
  const section = await database.prepare(`
    SELECT id FROM sections
    WHERE id = ? AND institution_id = ? AND archived_at IS NULL
  `)
    .get(period.sectionId, institutionId);
  if (!section) throw new HttpError(400, "Choose a class belonging to this institution.");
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

async function findClassGroup(database, institutionId, classId) {
  return database.prepare(`
    SELECT id FROM sections
    WHERE institution_id = ? AND class_id = ? AND is_class_group = 1 AND archived_at IS NULL
  `).get(institutionId, classId);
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
  const classId = String(classIdValue || "").trim() || null;
  const sectionId = String(sectionIdValue || "").trim() || null;
  if (classId) {
    const schoolClass = await database.prepare("SELECT id FROM classes WHERE id = ? AND institution_id = ?")
      .get(classId, institutionId);
    if (!schoolClass) throw new HttpError(400, "Choose a class belonging to this institution.");
    const section = sectionId
      ? await database.prepare(`
          SELECT id FROM sections
          WHERE id = ? AND class_id = ? AND institution_id = ? AND archived_at IS NULL
        `).get(sectionId, classId, institutionId)
      : await findClassGroup(database, institutionId, classId);
    if (!section) throw new HttpError(400, "Choose an active section belonging to this class.");
    return { classId, sectionId: section.id };
  }
  if (sectionId) throw new HttpError(400, "Choose a class for student placement.");
  return { classId: null, sectionId: null };
}

async function dispatchPushNotifications(database, {
  recordKey,
  sender,
  config,
  institutionId,
  recipients,
  eventKey,
  title,
  body,
  url
}) {
  if (!config.configured || !recipients.length) return { sent: 0, failed: 0 };
  const policy = await database.prepare(`
    SELECT status FROM institution_pilot_readiness
    WHERE institution_id = ? AND gate_key = 'school-policy'
  `).get(institutionId);
  if (policy?.status !== "verified") return { sent: 0, failed: 0 };
  const uniqueRecipients = new Map(recipients.map((recipient) =>
    [`${recipient.type}:${recipient.id}`, recipient]
  ));
  let sent = 0;
  let failed = 0;
  for (const recipient of uniqueRecipients.values()) {
    const tokens = await database.prepare(`
      SELECT token_hash, token_ciphertext FROM push_tokens
      WHERE institution_id = ? AND recipient_type = ? AND recipient_id = ?
    `).all(institutionId, recipient.type, recipient.id);
    for (const storedToken of tokens) {
      const deliveryKey = String(eventKey);
      const claimed = await database.prepare(`
        INSERT OR IGNORE INTO push_delivery_log (token_hash, event_key, created_at)
        VALUES (?, ?, ?)
      `).run(storedToken.token_hash, deliveryKey, Date.now());
      if (!claimed.changes) continue;
      try {
        await sender({
          token: decryptPushToken(storedToken.token_ciphertext, recordKey),
          title,
          body,
          url
        });
        sent += 1;
      } catch (error) {
        if (error.unregistered) {
          await database.prepare("DELETE FROM push_tokens WHERE token_hash = ?").run(storedToken.token_hash);
        } else {
          await database.prepare("DELETE FROM push_delivery_log WHERE token_hash = ? AND event_key = ?")
            .run(storedToken.token_hash, deliveryKey);
        }
        console.error(`Firebase push delivery failed for ${recipient.type}:`, error.message);
        failed += 1;
      }
    }
  }
  return { sent, failed };
}

async function processFeePushReminders(database, now, dispatch, config) {
  if (!config.configured) return { sent: 0, failed: 0 };
  const today = dateInTimeZone(now);
  const candidates = await database.prepare(`
    SELECT fee_cycles.id AS cycleId, fee_cycles.institution_id AS institutionId,
           fee_cycles.due_date AS dueDate, parent_records.id AS parentRecordId,
           institutions.features_json AS featuresJson
    FROM fee_cycles
    JOIN students ON students.id = fee_cycles.student_id
      AND students.institution_id = fee_cycles.institution_id
    JOIN parent_records ON parent_records.student_id = students.id
      AND parent_records.institution_id = students.institution_id
    JOIN institutions ON institutions.id = fee_cycles.institution_id
    WHERE fee_cycles.status = 'pending' AND fee_cycles.due_date <= ?
      AND students.archived_at IS NULL
  `).all(today);
  let sent = 0;
  let failed = 0;
  for (const candidate of candidates) {
    if (!parseInstitutionFeatures(candidate.featuresJson).feeManagement) continue;
    const dueAt = Date.parse(`${candidate.dueDate}T00:00:00.000Z`);
    const reminderWindow = Math.floor(Math.max(0, now - dueAt) / (48 * 60 * 60 * 1000));
    const result = await dispatch({
      institutionId: candidate.institutionId,
      recipients: [{ type: "parent", id: candidate.parentRecordId }],
      eventKey: `fee-reminder:${candidate.cycleId}:${reminderWindow}`,
      title: "School fee reminder",
      body: "A school fee is due. Sign in to view the details.",
      url: "/parent-dashboard.html"
    });
    sent += result.sent;
    failed += result.failed;
  }
  return { sent, failed };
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

function currentSchoolClock(now = Date.now(), timeZone = process.env.SCHOOL_TIME_ZONE || "Asia/Kolkata") {
  const date = dateInTimeZone(now, timeZone);
  const time = new Intl.DateTimeFormat("en-GB", {
    timeZone,
    hour: "2-digit",
    minute: "2-digit",
    hourCycle: "h23"
  }).format(new Date(now));
  return { date, time, dayOfWeek: new Date(`${date}T00:00:00Z`).getUTCDay() };
}

async function getZoneReaderStatus(database, institutionId, zoneId, now = Date.now()) {
  if (!zoneId) return { status: "not_configured", lastSeenAt: null };
  const latest = await database.prepare(`
    SELECT MAX(last_seen_at) AS lastSeenAt
    FROM zone_reader_heartbeats
    WHERE institution_id = ? AND zone_id = ?
  `).get(institutionId, zoneId);
  if (latest?.lastSeenAt === null || latest?.lastSeenAt === undefined) {
    return { status: "unknown", lastSeenAt: null };
  }
  return {
    status: now - latest.lastSeenAt <= READER_HEARTBEAT_TIMEOUT_MS ? "online" : "offline",
    lastSeenAt: latest.lastSeenAt
  };
}

async function getAutomaticAttendanceStatuses(database, institutionId, sectionId, date, studentIds, now = Date.now()) {
  const statuses = new Map(studentIds.map((studentId) => [studentId, "unverified"]));
  if (!studentIds.length) return statuses;
  const timeZone = process.env.SCHOOL_TIME_ZONE || "Asia/Kolkata";
  const clock = currentSchoolClock(now, timeZone);
  const dayOfWeek = new Date(`${date}T00:00:00Z`).getUTCDay();
  const periods = await database.prepare(`
    SELECT id, zone_id AS zoneId, starts_at AS startsAt, ends_at AS endsAt
    FROM timetable_periods
    WHERE institution_id = ? AND section_id = ? AND day_of_week = ? AND zone_id IS NOT NULL
    ORDER BY starts_at
  `).all(institutionId, sectionId, dayOfWeek);
  const present = new Set();
  for (const period of periods) {
    const start = schoolTimestamp(date, period.startsAt, timeZone);
    const end = schoolTimestamp(date, period.endsAt, timeZone);
    if (!Number.isFinite(start) || !Number.isFinite(end)) throw new HttpError(500, "The school timezone or timetable time is invalid.");
    if (date === clock.date && now >= start && now < end) {
      const readerStatus = await getZoneReaderStatus(database, institutionId, period.zoneId, now);
      if (readerStatus.status !== "online") continue;
    }
    const entries = await database.prepare(`
      SELECT DISTINCT student_id AS studentId
      FROM zone_events
      WHERE institution_id = ? AND zone_id = ? AND event_type = 'ENTER'
        AND student_id IN (${studentIds.map(() => "?").join(",")})
        AND occurred_at >= ? AND occurred_at <= ?
    `).all(institutionId, period.zoneId, ...studentIds, start, end);
    for (const entry of entries) present.add(entry.studentId);
  }
  const dayStart = schoolTimestamp(date, "00:00", timeZone);
  const dayEnd = schoolTimestamp(date, "23:59", timeZone) + 60_000;
  const leaves = await database.prepare(`
    SELECT DISTINCT student_id AS studentId
    FROM leave_requests
    WHERE institution_id = ? AND status = 'approved'
      AND student_id IN (${studentIds.map(() => "?").join(",")})
      AND starts_at < ? AND ends_at > ?
  `).all(institutionId, ...studentIds, dayEnd, dayStart);
  const excused = new Set(leaves.map((leave) => leave.studentId));
  for (const studentId of studentIds) {
    if (excused.has(studentId)) statuses.set(studentId, "excused");
    else if (present.has(studentId)) statuses.set(studentId, "present");
  }
  return statuses;
}

async function getCurrentClassroomPresence(database, institutionId, sectionId, now = Date.now()) {
  const timeZone = process.env.SCHOOL_TIME_ZONE || "Asia/Kolkata";
  const clock = currentSchoolClock(now, timeZone);
  const period = await database.prepare(`
    SELECT timetable_periods.id, timetable_periods.section_id AS sectionId,
           CASE WHEN campus_zones.id IS NULL THEN NULL ELSE timetable_periods.zone_id END AS zoneId,
           campus_zones.name AS roomName,
           timetable_periods.subject, timetable_periods.starts_at AS startsAt,
           timetable_periods.ends_at AS endsAt
    FROM timetable_periods
    LEFT JOIN campus_zones ON campus_zones.id = timetable_periods.zone_id
      AND campus_zones.institution_id = timetable_periods.institution_id
      AND campus_zones.is_active = 1 AND campus_zones.zone_type = 'classroom'
    WHERE timetable_periods.institution_id = ? AND timetable_periods.section_id = ?
      AND timetable_periods.day_of_week = ?
      AND timetable_periods.starts_at <= ? AND timetable_periods.ends_at > ?
    ORDER BY timetable_periods.starts_at
    LIMIT 1
  `).get(institutionId, sectionId, clock.dayOfWeek, clock.time, clock.time);

  if (!period) return { date: clock.date, period: null, students: [], alerts: [] };
  const readerStatus = await getZoneReaderStatus(database, institutionId, period.zoneId, now);
  const start = schoolTimestamp(clock.date, period.startsAt, timeZone);
  const roster = await database.prepare(`
    SELECT students.id, students.student_id AS studentId, students.name
    FROM student_enrollments
    JOIN students ON students.id = student_enrollments.student_id
    WHERE student_enrollments.institution_id = ? AND student_enrollments.section_id = ?
      AND student_enrollments.ended_at IS NULL AND students.archived_at IS NULL
    ORDER BY LOWER(students.name), LOWER(students.student_id)
  `).all(institutionId, sectionId);
  const activeStudents = await database.prepare(`
    SELECT id, student_id AS studentId, name
    FROM students
    WHERE institution_id = ? AND archived_at IS NULL
  `).all(institutionId);
  const latestEvents = await database.prepare(`
    SELECT current_events.student_id AS studentId, current_events.zone_id AS zoneId,
           current_events.event_type AS eventType, current_events.occurred_at AS occurredAt
    FROM (
      SELECT student_id, zone_id, event_type, occurred_at,
             ROW_NUMBER() OVER (PARTITION BY student_id ORDER BY occurred_at DESC, id DESC) AS event_rank
      FROM zone_events
      WHERE institution_id = ? AND occurred_at <= ?
    ) AS current_events
    WHERE current_events.event_rank = 1
  `).all(institutionId, now);
  const latestByStudent = new Map(latestEvents.map((event) => [event.studentId, event]));
  const schoolDayStart = schoolTimestamp(clock.date, "00:00", timeZone);
  const approvedLeave = await database.prepare(`
    SELECT student_id AS studentId
    FROM leave_requests
    WHERE institution_id = ? AND status = 'approved' AND starts_at <= ? AND ends_at > ?
  `).all(institutionId, now, now);
  const studentsOnLeave = new Set(approvedLeave.map((leave) => leave.studentId));
  const classroomEntries = period.zoneId
    ? await database.prepare(`
        SELECT DISTINCT student_id AS studentId
        FROM zone_events
        WHERE institution_id = ? AND zone_id = ? AND event_type = 'ENTER'
          AND occurred_at >= ? AND occurred_at <= ?
      `).all(institutionId, period.zoneId, start, now)
    : [];
  const studentsEnteredThisPeriod = new Set(classroomEntries.map((event) => event.studentId));
  const getStatus = (studentId) => {
    if (studentsOnLeave.has(studentId)) return "excused";
    if (!period.zoneId) return "zone_not_configured";
    if (readerStatus.status !== "online") return readerStatus.status === "offline" ? "reader_offline" : "reader_unknown";
    const event = latestByStudent.get(studentId);
    if (!event || event.occurredAt < schoolDayStart) return "not_detected";
    return event.eventType === "ENTER" && event.zoneId === period.zoneId
      ? "in_classroom"
      : "outside_classroom";
  };
  const students = roster.map((student) => {
    const event = latestByStudent.get(student.id);
    const status = getStatus(student.id);
    return {
      ...student,
      status,
      attendanceStatus: studentsOnLeave.has(student.id)
        ? "excused"
        : status === "in_classroom" || (readerStatus.status === "online" && studentsEnteredThisPeriod.has(student.id))
          ? "present"
          : "unverified",
      lastSeenAt: event?.occurredAt >= schoolDayStart ? event.occurredAt : null
    };
  });
  const rosterIds = new Set(roster.map((student) => student.id));
  const unexpected = readerStatus.status === "online" ? activeStudents
    .filter((student) => !rosterIds.has(student.id) && getStatus(student.id) === "in_classroom")
    .map((student) => ({ ...student, type: "unexpected_student" })) : [];
  const missing = readerStatus.status === "online" && now >= start + 5 * 60 * 1000
    ? students
      .filter((student) => student.attendanceStatus === "unverified")
      .map((student) => ({ ...student, type: "student_not_detected" }))
    : [];
  const alerts = readerStatus.status === "offline"
    ? [{ type: "reader_offline", name: period.roomName || "Classroom reader", studentId: "", subjectKey: `reader:${period.zoneId}` }]
    : [...missing, ...unexpected].map((alert) => ({ ...alert, subjectKey: `student:${alert.id}` }));
  return {
    date: clock.date,
    readerStatus,
    period: {
      ...period,
      startedAt: start
    },
    students,
    alerts
  };
}

async function syncClassroomPresenceAlerts(database, institutionId, sectionId, presence, now = Date.now()) {
  const clock = currentSchoolClock(now);
  if (!presence.period) {
    await database.prepare(`
      UPDATE classroom_presence_alerts
      SET status = 'resolved', resolved_at = ?, updated_at = ?
      WHERE institution_id = ? AND section_id = ? AND attendance_date = ?
        AND status IN ('active', 'acknowledged')
        AND timetable_period_id IN (
          SELECT id FROM timetable_periods WHERE section_id = ? AND day_of_week = ? AND ends_at <= ?
        )
    `).run(now, now, institutionId, sectionId, clock.date, sectionId, clock.dayOfWeek, clock.time);
    return [];
  }

  const upsert = database.prepare(`
    INSERT INTO classroom_presence_alerts
      (id, institution_id, section_id, timetable_period_id, attendance_date, subject_key,
       student_id, alert_type, status, created_at, updated_at)
    VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'active', ?, ?)
    ON CONFLICT(timetable_period_id, attendance_date, subject_key, alert_type) DO UPDATE SET
      status = CASE WHEN classroom_presence_alerts.status = 'resolved' THEN 'active' ELSE classroom_presence_alerts.status END,
      acknowledged_at = CASE WHEN classroom_presence_alerts.status = 'resolved' THEN NULL ELSE classroom_presence_alerts.acknowledged_at END,
      acknowledged_by = CASE WHEN classroom_presence_alerts.status = 'resolved' THEN NULL ELSE classroom_presence_alerts.acknowledged_by END,
      resolved_at = CASE WHEN classroom_presence_alerts.status = 'resolved' THEN NULL ELSE classroom_presence_alerts.resolved_at END,
      updated_at = excluded.updated_at
  `);
  for (const alert of presence.alerts) {
    await upsert.run(
      randomUUID(), institutionId, sectionId, presence.period.id, presence.date,
      alert.subjectKey, alert.id ? alert.id : null, alert.type, now, now
    );
  }
  const activeKeys = presence.alerts.map((alert) => alert.subjectKey);
  const resolveQuery = activeKeys.length
    ? `UPDATE classroom_presence_alerts SET status = 'resolved', resolved_at = ?, updated_at = ?
       WHERE institution_id = ? AND section_id = ? AND timetable_period_id = ? AND attendance_date = ?
         AND status IN ('active', 'acknowledged') AND subject_key NOT IN (${activeKeys.map(() => "?").join(",")})`
    : `UPDATE classroom_presence_alerts SET status = 'resolved', resolved_at = ?, updated_at = ?
       WHERE institution_id = ? AND section_id = ? AND timetable_period_id = ? AND attendance_date = ?
         AND status IN ('active', 'acknowledged')`;
  await database.prepare(resolveQuery).run(
    now, now, institutionId, sectionId, presence.period.id, presence.date, ...activeKeys
  );
  const alerts = await database.prepare(`
    SELECT classroom_presence_alerts.id, classroom_presence_alerts.alert_type AS type,
           classroom_presence_alerts.status, classroom_presence_alerts.created_at AS createdAt,
           classroom_presence_alerts.acknowledged_at AS acknowledgedAt,
           classroom_presence_alerts.student_id AS studentId,
           students.name, students.student_id AS externalStudentId,
           classroom_presence_alerts.subject_key AS subjectKey
    FROM classroom_presence_alerts
    LEFT JOIN students ON students.id = classroom_presence_alerts.student_id
    WHERE classroom_presence_alerts.institution_id = ? AND classroom_presence_alerts.section_id = ?
      AND classroom_presence_alerts.timetable_period_id = ? AND classroom_presence_alerts.attendance_date = ?
      AND classroom_presence_alerts.status IN ('active', 'acknowledged')
    ORDER BY classroom_presence_alerts.created_at, classroom_presence_alerts.id
  `).all(institutionId, sectionId, presence.period.id, presence.date);
  return alerts.map((alert) => ({
    ...alert,
    name: alert.name || presence.period.roomName || "Classroom reader",
    studentId: alert.externalStudentId || "",
    canAcknowledge: alert.status === "active"
  }));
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

async function createTeacherSetupToken(database, teacherId) {
  const token = randomBytes(32).toString("base64url");
  const expiresAt = Date.now() + 24 * 60 * 60 * 1000;
  await database.prepare("DELETE FROM teacher_setup_tokens WHERE teacher_id = ?").run(teacherId);
  await database.prepare(`
    INSERT INTO teacher_setup_tokens (token_hash, teacher_id, expires_at)
    VALUES (?, ?, ?)
  `).run(hashSessionToken(token), teacherId, expiresAt);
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
  busGpsWebhookToken = process.env.BUS_GPS_WEBHOOK_TOKEN,
  sendSetupEmail: setupEmailSender,
  pushEnvironment = process.env,
  sendPushNotification: pushSender,
  runBackgroundJobs = true
} = {}) {
  const database = providedDatabase || createApplicationDatabase(databasePath);
  const recordKey = providedRecordKey || loadRecordKey();
  const sendSetupEmail = setupEmailSender || sendInstitutionSetupEmail;
  const sendPush = pushSender || createFirebasePushSender({ environment: pushEnvironment });
  const getPushConfig = () => getFirebasePushConfig(pushEnvironment);
  const dispatchPush = (options) => dispatchPushNotifications(database, {
    recordKey,
    sender: sendPush,
    config: getPushConfig(),
    ...options
  });
  const databaseReady = Promise.resolve(database.ready).then(() => backfillGuardianLinks(database, recordKey));
  const limits = new Map();
  const runAttendanceAlerts = () => {
    databaseReady.then(() => processAttendanceAlerts(database))
      .catch((error) => console.error("Attendance alert worker failed:", error.message));
  };
  const attendanceAlertTimer = runBackgroundJobs ? setInterval(runAttendanceAlerts, 30 * 1000) : null;
  attendanceAlertTimer?.unref();
  let locationRetentionWorkerRunning = false;
  const runLocationRetentionWorker = () => {
    if (locationRetentionWorkerRunning) return;
    locationRetentionWorkerRunning = true;
    databaseReady.then(() => pruneExpiredLocationEvents(database))
      .catch((error) => console.error("Location-event retention worker failed:", error.message))
      .finally(() => { locationRetentionWorkerRunning = false; });
  };
  const locationRetentionTimer = runBackgroundJobs
    ? setInterval(runLocationRetentionWorker, 24 * 60 * 60 * 1000)
    : null;
  locationRetentionTimer?.unref();
  let feeReminderWorkerRunning = false;
  const runFeeReminderWorker = () => {
    if (feeReminderWorkerRunning) return;
    feeReminderWorkerRunning = true;
    databaseReady.then(async () => {
      await processFeeReminders(database);
      await processFeePushReminders(database, Date.now(), dispatchPush, getPushConfig());
    })
      .catch((error) => console.error("Fee reminder worker failed:", error.message))
      .finally(() => { feeReminderWorkerRunning = false; });
  };
  const feeReminderTimer = runBackgroundJobs ? setInterval(runFeeReminderWorker, 30 * 1000) : null;
  feeReminderTimer?.unref();
  if (runBackgroundJobs) {
    runFeeReminderWorker();
    runLocationRetentionWorker();
  }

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

      if (route === "POST /api/auth/teacher/login") {
        ensureSameOrigin(request);
        const retryAfter = consumeRateLimit(limits, request, "teacher-login", LOGIN_ATTEMPTS);
        if (retryAfter) {
          sendJson(response, 429, { error: "Too many sign-in attempts. Try again later." }, { "Retry-After": String(retryAfter) });
          return;
        }
        const body = await readJson(request);
        const email = normalizeEmail(body.email);
        const password = typeof body.password === "string" ? body.password : "";
        const teacher = isValidEmail(email)
          ? await database.prepare(`
              SELECT institution_teachers.id, institution_teachers.institution_id,
                     teacher_accounts.email, teacher_accounts.password_hash,
                     institutions.is_active AS institution_is_active
              FROM teacher_accounts
              JOIN institution_teachers ON institution_teachers.id = teacher_accounts.teacher_id
              JOIN institutions ON institutions.id = institution_teachers.institution_id
              WHERE LOWER(teacher_accounts.email) = LOWER(?)
            `).get(email)
          : null;
        const validPassword = await verifyPassword(password, teacher?.password_hash || dummyPasswordHash);
        if (!teacher || !teacher.password_hash || !validPassword) {
          sendJson(response, 401, { error: "Email or password is incorrect." });
          return;
        }
        if (teacher.institution_is_active !== 1) {
          sendJson(response, 403, { error: "This institution is inactive. Contact CampusKavach support." });
          return;
        }
        await issueTeacherSession(database, response, teacher);
        sendJson(response, 200, { authenticated: true, role: "teacher", email: teacher.email });
        return;
      }

      if (route === "POST /api/auth/teacher/setup") {
        ensureSameOrigin(request);
        const retryAfter = consumeRateLimit(limits, request, "teacher-setup", LOGIN_ATTEMPTS);
        if (retryAfter) {
          sendJson(response, 429, { error: "Too many setup attempts. Try again later." }, { "Retry-After": String(retryAfter) });
          return;
        }
        const body = await readJson(request);
        const token = typeof body.token === "string" ? body.token.trim() : "";
        if (!/^[A-Za-z0-9_-]{40,50}$/.test(token)) throw new HttpError(400, "This setup link is invalid or has expired.");
        try {
          assertPassword(body.password);
        } catch (error) {
          throw new HttpError(400, error.message);
        }
        const setupTokenHash = hashSessionToken(token);
        const passwordHash = await hashPassword(body.password);
        const teacher = await database.transaction(async (transactionDatabase) => {
          const setup = await transactionDatabase.prepare(`
            SELECT teacher_setup_tokens.teacher_id AS id, institution_teachers.institution_id
            FROM teacher_setup_tokens
            JOIN institution_teachers ON institution_teachers.id = teacher_setup_tokens.teacher_id
            JOIN institutions ON institutions.id = institution_teachers.institution_id
            WHERE teacher_setup_tokens.token_hash = ? AND teacher_setup_tokens.used_at IS NULL
              AND teacher_setup_tokens.expires_at > ? AND institutions.is_active = 1
          `).get(setupTokenHash, Date.now());
          if (!setup) throw new HttpError(400, "This setup link is invalid or has expired.");
          const updated = await transactionDatabase.prepare(`
            UPDATE teacher_setup_tokens SET used_at = ?
            WHERE token_hash = ? AND used_at IS NULL AND expires_at > ?
          `).run(Date.now(), setupTokenHash, Date.now());
          if (!updated.changes) throw new HttpError(400, "This setup link is invalid or has expired.");
          await transactionDatabase.prepare("UPDATE teacher_accounts SET password_hash = ? WHERE teacher_id = ?")
            .run(passwordHash, setup.id);
          await transactionDatabase.prepare("DELETE FROM teacher_sessions WHERE teacher_id = ?").run(setup.id);
          return setup;
        });
        await issueTeacherSession(database, response, teacher);
        sendJson(response, 200, { authenticated: true, role: "teacher" });
        return;
      }

      if (route === "POST /api/auth/teacher/logout") {
        ensureSameOrigin(request);
        await readJson(request);
        const token = readCookies(request).get("ck_teacher_session");
        if (token) {
          await database.prepare("DELETE FROM teacher_sessions WHERE token_hash = ?")
            .run(hashSessionToken(token));
        }
        response.setHeader("Set-Cookie", teacherSessionCookie("", 0));
        sendJson(response, 200, { authenticated: false });
        return;
      }

      const routeFeatures = requiredFeaturesForRoute(route);
      if (routeFeatures.length) {
        const featureSession = await findSession(database, request);
        const expectedRole = route.includes(" /api/parent/") ? "parent" : "institution";
        requireRole(featureSession, expectedRole);
        requireFeatures(featureSession, ...routeFeatures);
      }

      if (route === "GET /api/teacher/me") {
        const session = await requireTeacherSession(database, request);
        const sections = await getTeacherSections(database, session);
        sendJson(response, 200, {
          teacher: { id: session.teacher_id, name: session.teacher_name, email: session.email },
          institutionName: session.institution_name,
          features: session.features,
          timeZone: process.env.SCHOOL_TIME_ZONE || "Asia/Kolkata",
          today: dateInTimeZone(Date.now(), process.env.SCHOOL_TIME_ZONE || "Asia/Kolkata"),
          sections
        });
        return;
      }

      const teacherStudentsRoute = route.match(/^GET \/api\/teacher\/sections\/([\da-f-]{36})\/students$/i);
      if (teacherStudentsRoute) {
        const session = await requireTeacherSession(database, request);
        await requireTeacherTermSection(database, session, teacherStudentsRoute[1]);
        const students = await database.prepare(`
          SELECT id, student_id AS studentId, name
          FROM students
          WHERE institution_id = ? AND section_id = ? AND archived_at IS NULL
          ORDER BY LOWER(name), LOWER(student_id)
        `).all(session.institution_id, teacherStudentsRoute[1]);
        sendJson(response, 200, { students });
        return;
      }

      const teacherTimetableRoute = route.match(/^GET \/api\/teacher\/sections\/([\da-f-]{36})\/timetable$/i);
      if (teacherTimetableRoute) {
        const session = await requireTeacherSession(database, request);
        await requireTeacherTermSection(database, session, teacherTimetableRoute[1]);
        const periods = await database.prepare(`
          SELECT timetable_periods.subject, timetable_periods.teacher_name AS teacherName,
                 timetable_periods.day_of_week AS dayOfWeek, timetable_periods.starts_at AS startsAt,
                 timetable_periods.ends_at AS endsAt, campus_zones.name AS zoneName
          FROM timetable_periods
          LEFT JOIN campus_zones ON campus_zones.id = timetable_periods.zone_id
            AND campus_zones.institution_id = timetable_periods.institution_id
          WHERE timetable_periods.institution_id = ? AND timetable_periods.section_id = ?
          ORDER BY timetable_periods.day_of_week, timetable_periods.starts_at
        `).all(session.institution_id, teacherTimetableRoute[1]);
        sendJson(response, 200, { periods });
        return;
      }

      const teacherClassroomPresenceRoute = route.match(/^GET \/api\/teacher\/sections\/([\da-f-]{36})\/classroom-presence$/i);
      if (teacherClassroomPresenceRoute) {
        const session = await requireTeacherSession(database, request);
        requireFeatures(session, "schoolOperations", "locationMonitoring");
        await requireAssignedTeacherSection(database, session, teacherClassroomPresenceRoute[1]);
        const presence = await getCurrentClassroomPresence(
          database,
          session.institution_id,
          teacherClassroomPresenceRoute[1]
        );
        presence.alerts = await syncClassroomPresenceAlerts(
          database,
          session.institution_id,
          teacherClassroomPresenceRoute[1],
          presence
        );
        sendJson(response, 200, presence);
        return;
      }

      const teacherClassroomAlertAcknowledgeRoute = route.match(/^POST \/api\/teacher\/sections\/([\da-f-]{36})\/classroom-alerts\/([\da-f-]{36})\/acknowledge$/i);
      if (teacherClassroomAlertAcknowledgeRoute) {
        ensureSameOrigin(request);
        const session = await requireTeacherSession(database, request);
        await requireAssignedTeacherSection(database, session, teacherClassroomAlertAcknowledgeRoute[1]);
        const now = Date.now();
        const result = await database.prepare(`
          UPDATE classroom_presence_alerts
          SET status = 'acknowledged', acknowledged_at = ?, acknowledged_by = ?, updated_at = ?
          WHERE id = ? AND institution_id = ? AND section_id = ? AND status = 'active'
        `).run(
          now,
          session.teacher_id,
          now,
          teacherClassroomAlertAcknowledgeRoute[2],
          session.institution_id,
          teacherClassroomAlertAcknowledgeRoute[1]
        );
        if (!result.changes) {
          const existing = await database.prepare(`
            SELECT status FROM classroom_presence_alerts
            WHERE id = ? AND institution_id = ? AND section_id = ?
          `).get(teacherClassroomAlertAcknowledgeRoute[2], session.institution_id, teacherClassroomAlertAcknowledgeRoute[1]);
          if (!existing) throw new HttpError(404, "Classroom alert not found.");
          if (existing.status === "resolved") throw new HttpError(409, "This classroom alert has already been resolved.");
        }
        sendJson(response, 200, { acknowledged: true });
        return;
      }

      const teacherAttendanceReadRoute = route.match(/^GET \/api\/teacher\/sections\/([\da-f-]{36})\/attendance$/i);
      if (teacherAttendanceReadRoute) {
        const session = await requireTeacherSession(database, request);
        requireFeatures(session, "schoolOperations");
        await requireAssignedTeacherSection(database, session, teacherAttendanceReadRoute[1]);
        const attendanceDate = String(url.searchParams.get("date")
          || dateInTimeZone(Date.now(), process.env.SCHOOL_TIME_ZONE || "Asia/Kolkata"));
        const parsedDate = new Date(`${attendanceDate}T00:00:00Z`);
        if (!/^\d{4}-\d{2}-\d{2}$/.test(attendanceDate) || !Number.isFinite(parsedDate.getTime())
          || parsedDate.toISOString().slice(0, 10) !== attendanceDate) {
          throw new HttpError(400, "Choose a valid attendance date.");
        }
        const students = await database.prepare(`
          SELECT students.id, students.student_id AS studentId, students.name,
                 teacher_attendance_records.status, teacher_attendance_records.note
          FROM students
          LEFT JOIN teacher_attendance_records
            ON teacher_attendance_records.student_id = students.id
            AND teacher_attendance_records.section_id = students.section_id
            AND teacher_attendance_records.attendance_date = ?
          WHERE students.institution_id = ? AND students.section_id = ? AND students.archived_at IS NULL
          ORDER BY LOWER(students.name), LOWER(students.student_id)
        `).all(attendanceDate, session.institution_id, teacherAttendanceReadRoute[1]);
        const automaticStatuses = session.features.locationMonitoring
          ? await getAutomaticAttendanceStatuses(
            database,
            session.institution_id,
            teacherAttendanceReadRoute[1],
            attendanceDate,
            students.map((student) => student.id)
          )
          : new Map();
        const attendance = students.map((student) => ({
          ...student,
          autoStatus: automaticStatuses.get(student.id) || null
        }));
        const audit = await database.prepare(`
          SELECT teacher_attendance_audit.id, teacher_attendance_audit.student_id AS studentId,
                 students.name AS studentName, students.student_id AS externalStudentId,
                 teacher_attendance_audit.previous_status AS previousStatus,
                 teacher_attendance_audit.new_status AS newStatus,
                 teacher_attendance_audit.previous_note AS previousNote,
                 teacher_attendance_audit.new_note AS newNote,
                 teacher_attendance_audit.changed_at AS changedAt,
                 institution_teachers.name AS teacherName
          FROM teacher_attendance_audit
          JOIN students ON students.id = teacher_attendance_audit.student_id
          LEFT JOIN institution_teachers ON institution_teachers.id = teacher_attendance_audit.teacher_id
          WHERE teacher_attendance_audit.institution_id = ? AND teacher_attendance_audit.section_id = ?
            AND teacher_attendance_audit.attendance_date = ?
          ORDER BY teacher_attendance_audit.changed_at DESC, teacher_attendance_audit.id DESC
          LIMIT 100
        `).all(session.institution_id, teacherAttendanceReadRoute[1], attendanceDate);
        const register = await database.prepare(`
          SELECT status, submitted_by AS submittedBy, submitted_at AS submittedAt,
                 locked_by AS lockedBy, locked_at AS lockedAt
          FROM teacher_attendance_registers
          WHERE institution_id = ? AND section_id = ? AND attendance_date = ?
        `).get(session.institution_id, teacherAttendanceReadRoute[1], attendanceDate);
        sendJson(response, 200, {
          attendanceDate,
          students: attendance,
          audit,
          register: register || { status: "draft", submittedBy: null, submittedAt: null, lockedBy: null, lockedAt: null }
        });
        return;
      }

      const teacherAttendanceSubmitRoute = route.match(/^POST \/api\/teacher\/sections\/([\da-f-]{36})\/attendance\/submit$/i);
      if (teacherAttendanceSubmitRoute) {
        ensureSameOrigin(request);
        const session = await requireTeacherSession(database, request);
        requireFeatures(session, "schoolOperations");
        const body = await readJson(request);
        const attendanceDate = String(body.date || "");
        const parsedDate = new Date(`${attendanceDate}T00:00:00Z`);
        const today = dateInTimeZone(Date.now(), process.env.SCHOOL_TIME_ZONE || "Asia/Kolkata");
        if (!/^\d{4}-\d{2}-\d{2}$/.test(attendanceDate) || !Number.isFinite(parsedDate.getTime())
          || parsedDate.toISOString().slice(0, 10) !== attendanceDate || attendanceDate > today) {
          throw new HttpError(400, "Choose a valid attendance date that is not in the future.");
        }
        await database.transaction(async (transactionDatabase) => {
          await requireAssignedTeacherSection(transactionDatabase, session, teacherAttendanceSubmitRoute[1]);
          const students = await transactionDatabase.prepare(`
            SELECT id FROM students
            WHERE institution_id = ? AND section_id = ? AND archived_at IS NULL
          `).all(session.institution_id, teacherAttendanceSubmitRoute[1]);
          if (!students.length) throw new HttpError(409, "There are no active students in this section to submit.");
          const recorded = await transactionDatabase.prepare(`
            SELECT COUNT(*) AS count
            FROM teacher_attendance_records
            WHERE institution_id = ? AND section_id = ? AND attendance_date = ?
              AND student_id IN (
                SELECT id FROM students
                WHERE institution_id = ? AND section_id = ? AND archived_at IS NULL
              )
          `).get(
            session.institution_id, teacherAttendanceSubmitRoute[1], attendanceDate,
            session.institution_id, teacherAttendanceSubmitRoute[1]
          );
          if (recorded.count !== students.length) {
            throw new HttpError(409, "Review and save a status for every active student before submitting the register.");
          }
          const timestamp = Date.now();
          await transactionDatabase.prepare(`
            INSERT INTO teacher_attendance_registers
              (id, institution_id, section_id, attendance_date, status, submitted_by, submitted_at,
               locked_by, locked_at, updated_at)
            VALUES (?, ?, ?, ?, 'draft', NULL, NULL, NULL, NULL, ?)
            ON CONFLICT(section_id, attendance_date) DO NOTHING
          `).run(randomUUID(), session.institution_id, teacherAttendanceSubmitRoute[1], attendanceDate, timestamp);
          const current = await transactionDatabase.prepare(`
            SELECT status FROM teacher_attendance_registers
            WHERE institution_id = ? AND section_id = ? AND attendance_date = ?
          `).get(session.institution_id, teacherAttendanceSubmitRoute[1], attendanceDate);
          if (current.status !== "draft") throw new HttpError(409, "This attendance register has already been submitted or locked.");
          const updated = await transactionDatabase.prepare(`
            UPDATE teacher_attendance_registers
            SET status = 'submitted', submitted_by = ?, submitted_at = ?, updated_at = ?
            WHERE institution_id = ? AND section_id = ? AND attendance_date = ? AND status = 'draft'
          `).run(session.teacher_id, timestamp, timestamp,
            session.institution_id, teacherAttendanceSubmitRoute[1], attendanceDate);
          if (!updated.changes) throw new HttpError(409, "This attendance register has already been submitted or locked.");
          await transactionDatabase.prepare(`
            INSERT INTO teacher_attendance_register_events
              (id, institution_id, section_id, attendance_date, action, actor_type, actor_id, reason, occurred_at)
            VALUES (?, ?, ?, ?, 'submitted', 'teacher', ?, '', ?)
          `).run(randomUUID(), session.institution_id, teacherAttendanceSubmitRoute[1], attendanceDate,
            session.teacher_id, timestamp);
        });
        const [parents, staff] = await Promise.all([
          database.prepare(`
            SELECT DISTINCT parent_records.id
            FROM parent_records
            JOIN students ON students.id = parent_records.student_id
              AND students.institution_id = parent_records.institution_id
            WHERE parent_records.institution_id = ? AND students.section_id = ?
              AND students.archived_at IS NULL
          `).all(session.institution_id, teacherAttendanceSubmitRoute[1]),
          database.prepare("SELECT id FROM users WHERE institution_id = ? AND role = 'institution'")
            .all(session.institution_id)
        ]);
        await dispatchPush({
          institutionId: session.institution_id,
          recipients: [
            ...parents.map((parent) => ({ type: "parent", id: parent.id })),
            ...staff.map((user) => ({ type: "staff", id: user.id }))
          ],
          eventKey: `attendance-register:${teacherAttendanceSubmitRoute[1]}:${attendanceDate}`,
          title: "Class attendance updated",
          body: "Today's classroom attendance is available in CampusKavach.",
          url: "/portal.html"
        });
        sendJson(response, 200, { attendanceDate, status: "submitted" });
        return;
      }

      const teacherAttendanceSaveRoute = route.match(/^PUT \/api\/teacher\/sections\/([\da-f-]{36})\/attendance$/i);
      if (teacherAttendanceSaveRoute) {
        ensureSameOrigin(request);
        const session = await requireTeacherSession(database, request);
        requireFeatures(session, "schoolOperations");
        const body = await readJson(request);
        const attendanceDate = String(body.date || "");
        const parsedDate = new Date(`${attendanceDate}T00:00:00Z`);
        const today = dateInTimeZone(Date.now(), process.env.SCHOOL_TIME_ZONE || "Asia/Kolkata");
        if (!/^\d{4}-\d{2}-\d{2}$/.test(attendanceDate) || !Number.isFinite(parsedDate.getTime())
          || parsedDate.toISOString().slice(0, 10) !== attendanceDate || attendanceDate > today) {
          throw new HttpError(400, "Choose a valid attendance date that is not in the future.");
        }
        if (!Array.isArray(body.records) || body.records.length < 1 || body.records.length > 500) {
          throw new HttpError(400, "Submit attendance for the students in this section.");
        }
        const seenStudentIds = new Set();
        const records = body.records.map((record) => {
          const studentId = typeof record.studentId === "string" ? record.studentId.trim() : "";
          const status = String(record.status || "");
          const note = String(record.note || "").trim();
          if (!studentId || seenStudentIds.has(studentId) || !["present", "absent", "late", "excused"].includes(status)) {
            throw new HttpError(400, "Each student needs one valid attendance status.");
          }
          if (note.length > 300) throw new HttpError(400, "Attendance notes must be 300 characters or fewer.");
          seenStudentIds.add(studentId);
          return { studentId, status, note };
        });
        const summary = await database.transaction(async (transactionDatabase) => {
          await requireAssignedTeacherSection(transactionDatabase, session, teacherAttendanceSaveRoute[1]);
          const timestamp = Date.now();
          await transactionDatabase.prepare(`
            INSERT INTO teacher_attendance_registers
              (id, institution_id, section_id, attendance_date, status, submitted_by, submitted_at,
               locked_by, locked_at, updated_at)
            VALUES (?, ?, ?, ?, 'draft', NULL, NULL, NULL, NULL, ?)
            ON CONFLICT(section_id, attendance_date) DO NOTHING
          `).run(randomUUID(), session.institution_id, teacherAttendanceSaveRoute[1], attendanceDate, timestamp);
          const register = await transactionDatabase.prepare(`
            SELECT status FROM teacher_attendance_registers
            WHERE institution_id = ? AND section_id = ? AND attendance_date = ?
          `).get(session.institution_id, teacherAttendanceSaveRoute[1], attendanceDate);
          if (register.status !== "draft") {
            throw new HttpError(409, "This attendance register has been submitted. Ask the principal to reopen it before making changes.");
          }
          const editable = await transactionDatabase.prepare(`
            UPDATE teacher_attendance_registers SET updated_at = ?
            WHERE institution_id = ? AND section_id = ? AND attendance_date = ? AND status = 'draft'
          `).run(timestamp, session.institution_id, teacherAttendanceSaveRoute[1], attendanceDate);
          if (!editable.changes) {
            throw new HttpError(409, "This attendance register has been submitted. Ask the principal to reopen it before making changes.");
          }
          const students = await transactionDatabase.prepare(`
            SELECT id FROM students
            WHERE institution_id = ? AND section_id = ? AND archived_at IS NULL
          `).all(session.institution_id, teacherAttendanceSaveRoute[1]);
          if (students.length !== records.length || students.some((student) => !seenStudentIds.has(student.id))) {
            throw new HttpError(409, "The section roster changed. Refresh attendance and try again.");
          }
          for (const record of records) {
            const previous = await transactionDatabase.prepare(`
              SELECT status, note FROM teacher_attendance_records
              WHERE institution_id = ? AND section_id = ? AND student_id = ? AND attendance_date = ?
            `).get(session.institution_id, teacherAttendanceSaveRoute[1], record.studentId, attendanceDate);
            if (!previous || previous.status !== record.status || previous.note !== record.note) {
              await transactionDatabase.prepare(`
                INSERT INTO teacher_attendance_audit
                  (id, institution_id, section_id, student_id, teacher_id, attendance_date,
                   previous_status, new_status, previous_note, new_note, changed_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
              `).run(
                randomUUID(), session.institution_id, teacherAttendanceSaveRoute[1], record.studentId,
                session.teacher_id, attendanceDate, previous?.status || null, record.status,
                previous?.note || "", record.note, timestamp
              );
            }

            await transactionDatabase.prepare(`
              INSERT INTO teacher_attendance_records
                (id, institution_id, section_id, student_id, teacher_id, attendance_date, status, note, created_at, updated_at)
              VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
              ON CONFLICT(section_id, student_id, attendance_date) DO UPDATE SET
                teacher_id = excluded.teacher_id,
                status = excluded.status,
                note = excluded.note,
                updated_at = excluded.updated_at
            `).run(randomUUID(), session.institution_id, teacherAttendanceSaveRoute[1], record.studentId,
              session.teacher_id, attendanceDate, record.status, record.note, timestamp, timestamp);
          }
          return records.reduce((counts, record) => {
            counts[record.status] += 1;
            return counts;
          }, { present: 0, absent: 0, late: 0, excused: 0 });
        });
        sendJson(response, 200, { attendanceDate, counts: summary });
        return;
      }

      const teacherProgressReadRoute = route.match(/^GET \/api\/teacher\/sections\/([\da-f-]{36})\/progress$/i);
      if (teacherProgressReadRoute) {
        const session = await requireTeacherSession(database, request);
        await requireAssignedTeacherSection(database, session, teacherProgressReadRoute[1]);
        const records = await database.prepare(`
          SELECT teacher_progress_records.id, teacher_progress_records.student_id AS studentId,
                 students.student_id AS externalStudentId, students.name AS studentName,
                 teacher_progress_records.subject, teacher_progress_records.assessment,
                 teacher_progress_records.assessment_date AS assessmentDate,
                 teacher_progress_records.score, teacher_progress_records.maximum_score AS maximumScore,
                 teacher_progress_records.observation, teacher_progress_records.created_at AS createdAt
          FROM teacher_progress_records
          JOIN students ON students.id = teacher_progress_records.student_id
          WHERE teacher_progress_records.institution_id = ? AND teacher_progress_records.section_id = ?
          ORDER BY teacher_progress_records.assessment_date DESC, teacher_progress_records.created_at DESC
          LIMIT 200
        `).all(session.institution_id, teacherProgressReadRoute[1]);
        sendJson(response, 200, { records });
        return;
      }

      const teacherProgressCreateRoute = route.match(/^POST \/api\/teacher\/sections\/([\da-f-]{36})\/progress$/i);
      if (teacherProgressCreateRoute) {
        ensureSameOrigin(request);
        const session = await requireTeacherSession(database, request);
        const body = await readJson(request);
        const studentId = String(body.studentId || "").trim();
        const subject = String(body.subject || "").trim();
        const assessment = String(body.assessment || "").trim();
        const assessmentDate = String(body.assessmentDate || "");
        const observation = String(body.observation || "").trim();
        const parsedDate = new Date(`${assessmentDate}T00:00:00Z`);
        const today = dateInTimeZone(Date.now(), process.env.SCHOOL_TIME_ZONE || "Asia/Kolkata");
        if (subject.length < 1 || subject.length > 100 || assessment.length < 1 || assessment.length > 100
          || observation.length < 5 || observation.length > 1200
          || !/^\d{4}-\d{2}-\d{2}$/.test(assessmentDate) || !Number.isFinite(parsedDate.getTime())
          || parsedDate.toISOString().slice(0, 10) !== assessmentDate || assessmentDate > today) {
          throw new HttpError(400, "Provide a subject, assessment, valid date, and an observation between 5 and 1,200 characters.");
        }
        const scoreIsSet = body.score !== null && body.score !== undefined && body.score !== "";
        const maximumIsSet = body.maximumScore !== null && body.maximumScore !== undefined && body.maximumScore !== "";
        if (scoreIsSet !== maximumIsSet) throw new HttpError(400, "Enter both a score and maximum score, or leave both blank.");
        const score = scoreIsSet ? Number(body.score) : null;
        const maximumScore = maximumIsSet ? Number(body.maximumScore) : null;
        if (scoreIsSet && (!Number.isFinite(score) || !Number.isFinite(maximumScore)
          || score < 0 || maximumScore <= 0 || score > maximumScore || maximumScore > 100000)) {
          throw new HttpError(400, "The score must be between zero and the maximum score.");
        }
        const section = await requireAssignedTeacherSection(database, session, teacherProgressCreateRoute[1]);
        const student = await database.prepare(`
          SELECT id FROM students
          WHERE id = ? AND institution_id = ? AND section_id = ? AND archived_at IS NULL
        `).get(studentId, session.institution_id, section.sectionId);
        if (!student) throw new HttpError(404, "Student not found in this assigned section.");
        const id = randomUUID();
        const createdAt = Date.now();
        await database.prepare(`
          INSERT INTO teacher_progress_records
            (id, institution_id, section_id, student_id, teacher_id, subject, assessment,
             assessment_date, score, maximum_score, observation, created_at)
          VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        `).run(id, session.institution_id, section.sectionId, student.id, session.teacher_id, subject,
          assessment, assessmentDate, score, maximumScore, observation, createdAt);
        sendJson(response, 201, {
          record: {
            id, studentId, subject, assessment, assessmentDate, score, maximumScore, observation, createdAt
          }
        });
        return;
      }

      const teacherTermMarksReadRoute = route.match(/^GET \/api\/teacher\/sections\/([\da-f-]{36})\/term-marks$/i);
      if (teacherTermMarksReadRoute) {
        const session = await requireTeacherSession(database, request);
        const sectionId = teacherTermMarksReadRoute[1];
        await requireTeacherTermSection(database, session, sectionId);
        const terms = await database.prepare(`
          SELECT MAX(term) AS term, MAX(updated_at) AS latestUpdatedAt
          FROM teacher_term_marks
          WHERE institution_id = ? AND section_id = ?
          GROUP BY term_key
          ORDER BY latestUpdatedAt DESC
          LIMIT 20
        `).all(session.institution_id, sectionId);
        const expectedSubjects = await database.prepare(`
          SELECT DISTINCT TRIM(subject) AS subject
          FROM timetable_periods
          WHERE institution_id = ? AND section_id = ?
          ORDER BY LOWER(TRIM(subject))
        `).all(session.institution_id, sectionId);
        const requestedTerm = url.searchParams.get("term");
        let gradebook = null;
        if (requestedTerm !== null && requestedTerm.trim()) {
          const term = requestedTerm.trim();
          if (term.length > 80) throw new HttpError(400, "Term names must be 80 characters or fewer.");
          gradebook = await getTeacherTermGradebook(database, session, sectionId, term);
        }
        sendJson(response, 200, {
          terms: terms.map((entry) => entry.term),
          expectedSubjects: (gradebook
            ? gradebook.expectedSubjects.map((entry) => entry.subject)
            : expectedSubjects.map((entry) => String(entry.subject || "").trim()).filter(Boolean)),
          gradebook
        });
        return;
      }

      const teacherTermMarksSaveRoute = route.match(/^POST \/api\/teacher\/sections\/([\da-f-]{36})\/term-marks$/i);
      if (teacherTermMarksSaveRoute) {
        ensureSameOrigin(request);
        const session = await requireTeacherSession(database, request);
        const body = await readJson(request);
        const sectionId = teacherTermMarksSaveRoute[1];
        const term = String(body.term || "").trim();
        const submittedSubject = String(body.subject || "").trim();
        const maximumScore = Number(body.maximumScore);
        const passMark = Number(body.passMark);
        if (term.length < 1 || term.length > 80 || submittedSubject.length < 1 || submittedSubject.length > 100) {
          throw new HttpError(400, "Enter a term and choose a subject from the section timetable.");
        }
        if (typeof body.maximumScore === "boolean" || !Number.isFinite(maximumScore) || maximumScore <= 0 || maximumScore > 100000
          || body.passMark === "" || body.passMark === null || body.passMark === undefined
          || typeof body.passMark === "boolean" || !Number.isFinite(passMark) || passMark < 0 || passMark > maximumScore) {
          throw new HttpError(400, "Pass marks must be between zero and the subject maximum.");
        }
        if (!Array.isArray(body.records) || body.records.length === 0) {
          throw new HttpError(400, "Enter a result for every active student in the section.");
        }
        if (body.records.length > 500) throw new HttpError(400, "Submit no more than 500 student results at a time.");
        const seenStudentIds = new Set();
        const records = body.records.map((record) => {
          if (!record || typeof record !== "object" || Array.isArray(record)) {
            throw new HttpError(400, "Each student needs one valid subject result.");
          }
          const studentId = String(record.studentId || "").trim();
          const status = String(record.status || "scored").trim().toLowerCase();
          const remark = String(record.remark || "").trim();
          if (!studentId || seenStudentIds.has(studentId)
            || !["scored", "absent", "exempt"].includes(status)) {
            throw new HttpError(400, "Each student needs one valid subject result.");
          }
          const rawScore = record.score;
          let score = 0;
          if (status === "scored") {
            score = Number(rawScore);
            if (rawScore === "" || rawScore === null || rawScore === undefined
              || typeof rawScore === "boolean" || !Number.isFinite(score)
              || score < 0 || score > maximumScore) {
              throw new HttpError(400, "Scored results need a mark between zero and the subject maximum.");
            }
          } else if (rawScore !== "" && rawScore !== null && rawScore !== undefined) {
            throw new HttpError(400, "Absent and exempt results must not include a numeric mark.");
          }
          if (remark.length > 300) throw new HttpError(400, "Result remarks must be 300 characters or fewer.");
          if (status === "exempt" && !remark) {
            throw new HttpError(400, "Add a reason when marking a student exempt.");
          }
          seenStudentIds.add(studentId);
          return { studentId, score, status, remark: status === "absent" ? "Absent" : remark };
        });
        const termKey = term.toLowerCase();
        const submittedSubjectKey = submittedSubject.toLowerCase();
        await database.transaction(async (transactionDatabase) => {
          const section = await requireTeacherTermSection(transactionDatabase, session, sectionId);
          if (!section.isClassTeacher) {
            const subjectAssignment = await transactionDatabase.prepare(`
              SELECT id FROM section_subject_teachers
              WHERE institution_id = ? AND section_id = ? AND teacher_id = ? AND subject_key = ?
            `).get(session.institution_id, sectionId, session.teacher_id, submittedSubjectKey);
            if (!subjectAssignment) {
              throw new HttpError(403, "You can submit marks only for subjects assigned to you.");
            }
          }
          const currentTerm = await transactionDatabase.prepare(`
            SELECT status FROM teacher_terms
            WHERE institution_id = ? AND section_id = ? AND term_key = ?
          `).get(session.institution_id, sectionId, termKey);
          if (currentTerm?.status === "locked") {
            throw new HttpError(409, "This term is finalized. Ask the principal to reopen it before editing marks.");
          }
          let termSubjects = await transactionDatabase.prepare(`
            SELECT subject, subject_key AS subjectKey
            FROM teacher_term_subjects
            WHERE institution_id = ? AND section_id = ? AND term_key = ?
            ORDER BY LOWER(subject)
          `).all(session.institution_id, section.sectionId, termKey);
          if (!termSubjects.length) {
            const scheduledSubjects = await transactionDatabase.prepare(`
              SELECT DISTINCT TRIM(subject) AS subject
              FROM timetable_periods
              WHERE institution_id = ? AND section_id = ?
            `).all(session.institution_id, section.sectionId);
            const uniqueSubjects = new Map();
            for (const entry of scheduledSubjects) {
              const subjectName = String(entry.subject || "").trim();
              if (subjectName && !uniqueSubjects.has(subjectName.toLowerCase())) {
                uniqueSubjects.set(subjectName.toLowerCase(), subjectName);
              }
            }
            if (!uniqueSubjects.size) {
              throw new HttpError(409, "Add subjects to this section's timetable before entering term marks.");
            }
            for (const [subjectKey, subjectName] of uniqueSubjects) {
              await transactionDatabase.prepare(`
                INSERT INTO teacher_term_subjects
                  (id, institution_id, section_id, term, term_key, subject, subject_key, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
              `).run(randomUUID(), session.institution_id, section.sectionId, term, termKey,
                subjectName, subjectKey, Date.now());
            }
            termSubjects = [...uniqueSubjects.entries()].map(([subjectKey, subject]) => ({ subject, subjectKey }));
          }
          const subject = termSubjects
            .find((entry) => entry.subjectKey === submittedSubjectKey)?.subject;
          if (!subject) throw new HttpError(400, "Choose a subject configured on this section's timetable.");
          const activeStudents = await transactionDatabase.prepare(`
            SELECT id FROM students
            WHERE institution_id = ? AND section_id = ? AND archived_at IS NULL
          `).all(session.institution_id, section.sectionId);
          if (!activeStudents.length || activeStudents.length !== records.length
            || activeStudents.some((student) => !seenStudentIds.has(student.id))) {
            throw new HttpError(409, "Refresh the class roster and enter a result for every active student.");
          }
          const timestamp = Date.now();
          await transactionDatabase.prepare(`
            INSERT INTO teacher_terms
              (id, institution_id, section_id, term, term_key, status, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, 'draft', ?, ?)
            ON CONFLICT(section_id, term_key) DO NOTHING
          `).run(randomUUID(), session.institution_id, section.sectionId, term, termKey, timestamp, timestamp);
          for (const record of records) {
            const previous = await transactionDatabase.prepare(`
              SELECT score, maximum_score AS maximumScore, pass_mark AS passMark, status, remark
              FROM teacher_term_marks
              WHERE institution_id = ? AND section_id = ? AND term_key = ? AND subject_key = ? AND student_id = ?
            `).get(session.institution_id, section.sectionId, termKey, subject.toLowerCase(), record.studentId);
            const newData = {
              score: record.score,
              maximumScore,
              passMark,
              status: record.status,
              remark: record.remark
            };
            await transactionDatabase.prepare(`
              INSERT INTO teacher_term_mark_audit
                (id, institution_id, section_id, term, term_key, action, actor_type, actor_id,
                 student_id, subject, previous_data, new_data, occurred_at)
              VALUES (?, ?, ?, ?, ?, 'mark_saved', 'teacher', ?, ?, ?, ?, ?, ?)
            `).run(randomUUID(), session.institution_id, section.sectionId, term, termKey,
              session.teacher_id, record.studentId, subject,
              previous ? JSON.stringify({
                score: Number(previous.score),
                maximumScore: Number(previous.maximumScore),
                passMark: Number(previous.passMark),
                status: previous.status,
                remark: previous.remark
              }) : null,
              JSON.stringify(newData), timestamp);
            await transactionDatabase.prepare(`
              INSERT INTO teacher_term_marks
                (id, institution_id, section_id, student_id, teacher_id, term, term_key, subject, subject_key,
                 score, maximum_score, pass_mark, status, remark, created_at, updated_at)
              VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
              ON CONFLICT(section_id, term_key, subject_key, student_id) DO UPDATE SET
                teacher_id = excluded.teacher_id,
                term = excluded.term,
                subject = excluded.subject,
                score = excluded.score,
                maximum_score = excluded.maximum_score,
                pass_mark = excluded.pass_mark,
                status = excluded.status,
                remark = excluded.remark,
                updated_at = excluded.updated_at
            `).run(randomUUID(), session.institution_id, section.sectionId, record.studentId, session.teacher_id,
              term, termKey, subject, subject.toLowerCase(), record.score, maximumScore, passMark,
              record.status, record.remark, timestamp, timestamp);
          }
          await transactionDatabase.prepare(`
            UPDATE teacher_terms SET updated_at = ?
            WHERE institution_id = ? AND section_id = ? AND term_key = ?
          `).run(timestamp, session.institution_id, section.sectionId, termKey);
        });
        const gradebook = await getTeacherTermGradebook(database, session, sectionId, term);
        sendJson(response, 200, { gradebook });
        return;
      }

      if (route === "GET /api/teacher/referrals") {
        const session = await requireTeacherSession(database, request);
        const referrals = await database.prepare(`
          SELECT teacher_referrals.id, teacher_referrals.section_id AS sectionId,
                 teacher_referrals.student_id AS studentId, students.name AS studentName,
                 classes.name AS className, sections.name AS sectionName,
                 teacher_referrals.category, teacher_referrals.priority, teacher_referrals.details,
                 teacher_referrals.status, teacher_referrals.resolution_note AS resolutionNote,
                 teacher_referrals.created_at AS createdAt, teacher_referrals.resolved_at AS resolvedAt
          FROM teacher_referrals
          LEFT JOIN students ON students.id = teacher_referrals.student_id
          LEFT JOIN sections ON sections.id = teacher_referrals.section_id
          LEFT JOIN classes ON classes.id = sections.class_id
          WHERE teacher_referrals.institution_id = ? AND teacher_referrals.teacher_id = ?
          ORDER BY CASE teacher_referrals.status WHEN 'open' THEN 0 ELSE 1 END,
            teacher_referrals.created_at DESC
          LIMIT 100
        `).all(session.institution_id, session.teacher_id);
        sendJson(response, 200, { referrals });
        return;
      }

      if (route === "POST /api/teacher/referrals") {
        ensureSameOrigin(request);
        const session = await requireTeacherSession(database, request);
        const body = await readJson(request);
        const sectionId = String(body.sectionId || "").trim();
        const studentId = String(body.studentId || "").trim();
        const category = String(body.category || "");
        const priority = String(body.priority || "");
        const details = String(body.details || "").trim();
        if (!["academic", "wellbeing", "behavior", "other"].includes(category)
          || !["low", "normal", "urgent"].includes(priority) || details.length < 5 || details.length > 2000) {
          throw new HttpError(400, "Choose a referral type and priority, and add details between 5 and 2,000 characters.");
        }
        const section = await requireAssignedTeacherSection(database, session, sectionId);
        const student = await database.prepare(`
          SELECT id FROM students
          WHERE id = ? AND institution_id = ? AND section_id = ? AND archived_at IS NULL
        `).get(studentId, session.institution_id, section.sectionId);
        if (!student) throw new HttpError(404, "Student not found in this assigned section.");
        const id = randomUUID();
        const createdAt = Date.now();
        await database.prepare(`
          INSERT INTO teacher_referrals
            (id, institution_id, section_id, student_id, teacher_id, category, priority, details, created_at)
          VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        `).run(id, session.institution_id, section.sectionId, student.id, session.teacher_id,
          category, priority, details, createdAt);
        sendJson(response, 201, { referral: { id, sectionId, studentId, category, priority, details, status: "open", createdAt } });
        return;
      }

      const teacherAnnouncementRoute = route.match(/^GET \/api\/teacher\/sections\/([\da-f-]{36})\/announcements$/i);
      if (teacherAnnouncementRoute) {
        const session = await requireTeacherSession(database, request);
        requireFeatures(session, "parentPortal");
        await requireAssignedTeacherSection(database, session, teacherAnnouncementRoute[1]);
        const announcements = await database.prepare(`
          SELECT id, title, message, created_at AS createdAt
          FROM class_announcements
          WHERE institution_id = ? AND section_id = ?
          ORDER BY created_at DESC
          LIMIT 100
        `).all(session.institution_id, teacherAnnouncementRoute[1]);
        sendJson(response, 200, { announcements });
        return;
      }

      const teacherAnnouncementCreateRoute = route.match(/^POST \/api\/teacher\/sections\/([\da-f-]{36})\/announcements$/i);
      if (teacherAnnouncementCreateRoute) {
        ensureSameOrigin(request);
        const session = await requireTeacherSession(database, request);
        requireFeatures(session, "parentPortal");
        const section = await requireAssignedTeacherSection(database, session, teacherAnnouncementCreateRoute[1]);
        const body = await readJson(request);
        const title = String(body.title || "").trim();
        const message = String(body.message || "").trim();
        if (title.length < 3 || title.length > 120 || message.length < 5 || message.length > 2000) {
          throw new HttpError(400, "Enter a title (3–120 characters) and announcement (5–2,000 characters).");
        }
        const id = randomUUID();
        const createdAt = Date.now();
        await database.prepare(`
          INSERT INTO class_announcements (id, institution_id, section_id, teacher_id, title, message, created_at)
          VALUES (?, ?, ?, ?, ?, ?, ?)
        `).run(id, session.institution_id, section.sectionId, session.teacher_id, title, message, createdAt);
        const [parents, teachers, staff] = await Promise.all([
          database.prepare(`
            SELECT DISTINCT parent_records.id
            FROM parent_records
            JOIN students ON students.id = parent_records.student_id
              AND students.institution_id = parent_records.institution_id
            WHERE parent_records.institution_id = ? AND students.section_id = ?
              AND students.archived_at IS NULL
          `).all(session.institution_id, section.sectionId),
          database.prepare(`
            SELECT teacher_id AS id FROM section_class_teachers
            WHERE institution_id = ? AND section_id = ?
            UNION
            SELECT teacher_id AS id FROM section_subject_teachers
            WHERE institution_id = ? AND section_id = ?
          `).all(session.institution_id, section.sectionId, session.institution_id, section.sectionId),
          database.prepare(`
            SELECT id FROM users WHERE institution_id = ? AND role = 'institution'
          `).all(session.institution_id)
        ]);
        await dispatchPush({
          institutionId: session.institution_id,
          recipients: [
            ...parents.map((parent) => ({ type: "parent", id: parent.id })),
            ...teachers.filter((teacher) => teacher.id !== session.teacher_id)
              .map((teacher) => ({ type: "teacher", id: teacher.id })),
            ...staff.map((user) => ({ type: "staff", id: user.id }))
          ],
          eventKey: `class-announcement:${id}`,
          title: "New class announcement",
          body: "A new announcement is available in CampusKavach.",
          url: "/portal.html"
        });
        sendJson(response, 201, { announcement: { id, sectionId: section.sectionId, title, message, createdAt } });
        return;
      }

      if (route === "GET /api/institution/teacher-referrals") {
        const session = await findSession(database, request);
        requireRole(session, "institution");
        requireFeatures(session, "schoolOperations");
        const referrals = await database.prepare(`
          SELECT teacher_referrals.id, teacher_referrals.section_id AS sectionId,
                 teacher_referrals.student_id AS studentId, students.name AS studentName,
                 students.student_id AS externalStudentId, classes.name AS className,
                 sections.name AS sectionName, institution_teachers.name AS teacherName,
                 teacher_referrals.category, teacher_referrals.priority, teacher_referrals.details,
                 teacher_referrals.status, teacher_referrals.resolution_note AS resolutionNote,
                 teacher_referrals.created_at AS createdAt, teacher_referrals.resolved_at AS resolvedAt
          FROM teacher_referrals
          LEFT JOIN students ON students.id = teacher_referrals.student_id
          LEFT JOIN sections ON sections.id = teacher_referrals.section_id
          LEFT JOIN classes ON classes.id = sections.class_id
          LEFT JOIN institution_teachers ON institution_teachers.id = teacher_referrals.teacher_id
          WHERE teacher_referrals.institution_id = ?
          ORDER BY CASE teacher_referrals.status WHEN 'open' THEN 0 ELSE 1 END,
            CASE teacher_referrals.priority WHEN 'urgent' THEN 0 WHEN 'normal' THEN 1 ELSE 2 END,
            teacher_referrals.created_at DESC
          LIMIT 200
        `).all(session.institution_id);
        sendJson(response, 200, { referrals });
        return;
      }

      const resolveTeacherReferralRoute = route.match(/^PATCH \/api\/institution\/teacher-referrals\/([\da-f-]{36})$/i);
      if (resolveTeacherReferralRoute) {
        ensureSameOrigin(request);
        const session = await findSession(database, request);
        requireRole(session, "institution");
        requireFeatures(session, "schoolOperations");
        const body = await readJson(request);
        if (body.status !== "resolved") throw new HttpError(400, "Teacher follow-ups can only be marked resolved.");
        const resolutionNote = String(body.resolutionNote || "").trim();
        if (resolutionNote.length > 500) throw new HttpError(400, "Resolution notes must be 500 characters or fewer.");
        const result = await database.prepare(`
          UPDATE teacher_referrals
          SET status = 'resolved', resolution_note = ?, resolved_at = ?, resolved_by = ?
          WHERE id = ? AND institution_id = ? AND status = 'open'
        `).run(resolutionNote, Date.now(), session.user_id, resolveTeacherReferralRoute[1], session.institution_id);
        if (!result.changes) {
          const exists = await database.prepare("SELECT id FROM teacher_referrals WHERE id = ? AND institution_id = ?")
            .get(resolveTeacherReferralRoute[1], session.institution_id);
          if (!exists) throw new HttpError(404, "Teacher follow-up not found.");
          throw new HttpError(409, "This follow-up was already resolved. Refresh the list.");
        }
        sendJson(response, 200, { resolved: true });
        return;
      }

      if (route === "GET /api/parent/announcements") {
        const session = await findSession(database, request);
        requireRole(session, "parent");
        requireFeatures(session, "parentPortal", "schoolOperations");
        const children = await getParentChildren(database, session);
        if (!children.length) {
          sendJson(response, 200, { announcements: [] });
          return;
        }
        const studentPlaceholders = children.map(() => "?").join(", ");
        const announcements = await database.prepare(`
          SELECT DISTINCT class_announcements.id, class_announcements.title, class_announcements.message,
                 class_announcements.created_at AS createdAt, classes.name AS className,
                 sections.name AS sectionName, institution_teachers.name AS teacherName
          FROM class_announcements
          JOIN sections ON sections.id = class_announcements.section_id
            AND sections.institution_id = class_announcements.institution_id
          JOIN classes ON classes.id = sections.class_id AND classes.institution_id = sections.institution_id
          JOIN students ON students.section_id = sections.id AND students.institution_id = sections.institution_id
            AND students.archived_at IS NULL
          LEFT JOIN institution_teachers ON institution_teachers.id = class_announcements.teacher_id
          WHERE class_announcements.institution_id = ? AND students.id IN (${studentPlaceholders})
          ORDER BY class_announcements.created_at DESC
          LIMIT 100
        `).all(session.institution_id, ...children.map((child) => child.id));
        sendJson(response, 200, { announcements });
        return;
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

      if (route === "GET /api/institution/transport") {
        const session = await findSession(database, request);
        requireRole(session, "institution");
        requireFeatures(session, "schoolOperations");
        const [routes, stops, buses, assignments] = await Promise.all([
          database.prepare(`
            SELECT id, name FROM transport_routes
            WHERE institution_id = ? ORDER BY LOWER(name), id
          `).all(session.institution_id),
          database.prepare(`
            SELECT id, route_id AS routeId, name, stop_order AS stopOrder,
                   scheduled_arrival_time AS scheduledArrivalTime,
                   latitude, longitude
            FROM transport_stops WHERE institution_id = ?
            ORDER BY route_id, stop_order
          `).all(session.institution_id),
          database.prepare(`
            SELECT transport_buses.id, transport_buses.route_id AS routeId,
                   transport_buses.vehicle_number AS vehicleNumber,
                   bus_latest_locations.latitude, bus_latest_locations.longitude,
                   bus_latest_locations.occurred_at AS occurredAt
            FROM transport_buses
            LEFT JOIN bus_latest_locations
              ON bus_latest_locations.bus_id = transport_buses.id
              AND bus_latest_locations.institution_id = transport_buses.institution_id
            WHERE transport_buses.institution_id = ?
            ORDER BY LOWER(transport_buses.vehicle_number)
          `).all(session.institution_id),
          database.prepare(`
            SELECT student_transport_assignments.student_id AS studentId,
                   student_transport_assignments.bus_id AS busId,
                   student_transport_assignments.stop_id AS stopId,
                   students.name AS studentName,
                   students.student_id AS externalStudentId
            FROM student_transport_assignments
            JOIN students ON students.id = student_transport_assignments.student_id
              AND students.institution_id = student_transport_assignments.institution_id
            WHERE student_transport_assignments.institution_id = ?
              AND students.archived_at IS NULL
            ORDER BY LOWER(students.name)
          `).all(session.institution_id)
        ]);
        const now = Date.now();
        sendJson(response, 200, {
          timeZone: process.env.SCHOOL_TIME_ZONE || "Asia/Kolkata",
          routes,
          stops,
          buses: buses.map((bus) => {
            const fresh = Number.isFinite(Number(bus.occurredAt))
              && now - Number(bus.occurredAt) >= 0
              && now - Number(bus.occurredAt) <= 5 * 60 * 1000;
            return {
              id: bus.id,
              routeId: bus.routeId,
              vehicleNumber: bus.vehicleNumber,
              locationStatus: !bus.occurredAt ? "waiting_for_gps" : fresh ? "current" : "stale",
              location: fresh ? {
                latitude: bus.latitude,
                longitude: bus.longitude,
                occurredAt: Number(bus.occurredAt)
              } : null
            };
          }),
          assignments
        });
        return;
      }

      if (route === "GET /api/push/config") {
        const config = getPushConfig();
        sendJson(response, 200, {
          configured: config.configured,
          firebaseConfig: config.configured ? config.firebaseConfig : null,
          vapidKey: config.configured ? config.vapidKey : null
        });
        return;
      }

      const pushRegistrationRoute = route.match(/^POST \/api\/push\/(register|unregister)$/i);
      if (pushRegistrationRoute) {
        ensureSameOrigin(request);
        const body = await readJson(request);
        const token = String(body.token || "").trim();
        if (token.length < 20 || token.length > 4096 || /\s/.test(token)) {
          throw new HttpError(400, "A valid Firebase messaging token is required.");
        }
        const teacherSession = await findTeacherSession(database, request);
        let recipient;
        if (teacherSession) {
          requireFeatures(teacherSession, "schoolOperations");
          recipient = {
            type: "teacher",
            id: teacherSession.teacher_id,
            institutionId: teacherSession.institution_id
          };
        } else {
          const session = await findSession(database, request);
          if (!session) throw new HttpError(401, "Sign in to manage push notifications.");
          if (session.role === "institution") {
            requireFeatures(session, "schoolOperations");
            recipient = { type: "staff", id: session.user_id, institutionId: session.institution_id };
          } else if (session.role === "parent") {
            requireFeatures(session, "parentPortal");
            recipient = { type: "parent", id: session.parent_record_id, institutionId: session.institution_id };
          } else {
            throw new HttpError(403, "Push notifications are available to school staff, teachers, and guardians.");
          }
        }
        const tokenHash = fingerprintPushToken(token, recordKey);
        if (pushRegistrationRoute[1].toLowerCase() === "unregister") {
          await database.prepare(`
            DELETE FROM push_tokens
            WHERE token_hash = ? AND institution_id = ? AND recipient_type = ? AND recipient_id = ?
          `).run(tokenHash, recipient.institutionId, recipient.type, recipient.id);
          sendJson(response, 200, { registered: false });
          return;
        }
        if (!getPushConfig().configured) {
          throw new HttpError(503, "Firebase push is not configured or enabled for this school.");
        }
        const policy = await database.prepare(`
          SELECT status FROM institution_pilot_readiness
          WHERE institution_id = ? AND gate_key = 'school-policy'
        `).get(recipient.institutionId);
        if (policy?.status !== "verified") {
          throw new HttpError(409, "The school must approve its notification policy before enabling push alerts.");
        }
        await database.prepare(`
          INSERT INTO push_tokens
            (token_hash, institution_id, recipient_type, recipient_id, token_ciphertext, updated_at)
          VALUES (?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
          ON CONFLICT(token_hash) DO UPDATE SET
            institution_id = excluded.institution_id,
            recipient_type = excluded.recipient_type,
            recipient_id = excluded.recipient_id,
            token_ciphertext = excluded.token_ciphertext,
            updated_at = CURRENT_TIMESTAMP
        `).run(tokenHash, recipient.institutionId, recipient.type, recipient.id, encryptPushToken(token, recordKey));
        sendJson(response, 200, { registered: true });
        return;
      }

      if (route === "GET /api/institution/notifications/status") {
        const session = await findSession(database, request);
        requireRole(session, "institution");
        requireFeatures(session, "schoolOperations");
        const pushConfig = getPushConfig();
        const schoolPolicy = await database.prepare(`
          SELECT status FROM institution_pilot_readiness
          WHERE institution_id = ? AND gate_key = 'school-policy'
        `).get(session.institution_id);
        const pushEnabled = pushConfig.configured && schoolPolicy?.status === "verified";
        sendJson(response, 200, {
          inApp: { status: "available", deliveryEnabled: true },
          sms: { status: "provider_unconfigured", deliveryEnabled: false },
          push: {
            status: !pushConfig.configured ? "provider_unconfigured" : pushEnabled ? "configured" : "approval_required",
            deliveryEnabled: pushEnabled,
            audiences: ["parents_guardians", "teachers_staff"],
            events: ["attendance_changes", "class_announcements", "fee_due_reminders", "transport_updates"]
          },
          outboundDeliveryEnabled: pushEnabled,
          nextStep: !pushConfig.configured
            ? pushConfig.issues.join(" ")
            : !pushEnabled
              ? "Verify the school-policy approval gate before enabling push alerts."
              : pushEnabled
        });
        return;
      }

      if (route === "POST /api/institution/transport/routes") {
        ensureSameOrigin(request);
        const session = await findSession(database, request);
        requireRole(session, "institution");
        requireFeatures(session, "schoolOperations");
        const body = await readJson(request);
        const name = String(body.name || "").trim();
        if (name.length < 2 || name.length > 80) throw new HttpError(400, "Route name must be 2 to 80 characters.");
        const id = randomUUID();
        try {
          await database.prepare(`
            INSERT INTO transport_routes (id, institution_id, name, created_at) VALUES (?, ?, ?, ?)
          `).run(id, session.institution_id, name, Date.now());
        } catch (error) {
          if (isUniqueConstraintError(error)) throw new HttpError(409, "A route with that name already exists.");
          throw error;
        }
        sendJson(response, 201, { id, name });
        return;
      }

      if (route === "POST /api/institution/transport/buses") {
        ensureSameOrigin(request);
        const session = await findSession(database, request);
        requireRole(session, "institution");
        requireFeatures(session, "schoolOperations");
        const body = await readJson(request);
        const routeId = String(body.routeId || "").trim();
        const vehicleNumber = String(body.vehicleNumber || "").trim();
        if (!routeId || vehicleNumber.length < 2 || vehicleNumber.length > 40) {
          throw new HttpError(400, "Choose a route and enter a vehicle number between 2 and 40 characters.");
        }
        const selectedRoute = await database.prepare(`
          SELECT id FROM transport_routes WHERE id = ? AND institution_id = ?
        `).get(routeId, session.institution_id);
        if (!selectedRoute) throw new HttpError(404, "Transport route not found.");
        const id = randomUUID();
        try {
          await database.prepare(`
            INSERT INTO transport_buses (id, institution_id, route_id, vehicle_number, created_at)
            VALUES (?, ?, ?, ?, ?)
          `).run(id, session.institution_id, routeId, vehicleNumber, Date.now());
        } catch (error) {
          if (isUniqueConstraintError(error)) throw new HttpError(409, "A bus with that vehicle number already exists.");
          throw error;
        }
        sendJson(response, 201, { id, routeId, vehicleNumber });
        return;
      }

      if (route === "POST /api/institution/transport/stops") {
        ensureSameOrigin(request);
        const session = await findSession(database, request);
        requireRole(session, "institution");
        requireFeatures(session, "schoolOperations");
        const body = await readJson(request);
        const routeId = String(body.routeId || "").trim();
        const name = String(body.name || "").trim();
        const stopOrder = parseFiniteNumberInput(body.stopOrder);
        const scheduledArrivalTime = String(body.scheduledArrivalTime || "").trim();
        const latitude = parseFiniteNumberInput(body.latitude);
        const longitude = parseFiniteNumberInput(body.longitude);
        if (!routeId || name.length < 2 || name.length > 80 || !Number.isInteger(stopOrder) || stopOrder < 1
          || !/^([01]\d|2[0-3]):[0-5]\d$/.test(scheduledArrivalTime)
          || !Number.isFinite(latitude) || latitude < -90 || latitude > 90
          || !Number.isFinite(longitude) || longitude < -180 || longitude > 180) {
          throw new HttpError(400, "Provide a route, stop name, positive stop order, 24-hour scheduled time, and valid coordinates.");
        }
        const selectedRoute = await database.prepare(`
          SELECT id FROM transport_routes WHERE id = ? AND institution_id = ?
        `).get(routeId, session.institution_id);
        if (!selectedRoute) throw new HttpError(404, "Transport route not found.");
        const id = randomUUID();
        try {
          await database.prepare(`
            INSERT INTO transport_stops
              (id, institution_id, route_id, name, stop_order, scheduled_arrival_time, latitude, longitude)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
          `).run(id, session.institution_id, routeId, name, stopOrder, scheduledArrivalTime, latitude, longitude);
        } catch (error) {
          if (isUniqueConstraintError(error)) throw new HttpError(409, "That stop name or order is already used on this route.");
          throw error;
        }
        sendJson(response, 201, { id, routeId, name, stopOrder, scheduledArrivalTime, latitude, longitude });
        return;
      }

      if (route === "PUT /api/institution/transport/assignments") {
        ensureSameOrigin(request);
        const session = await findSession(database, request);
        requireRole(session, "institution");
        requireFeatures(session, "schoolOperations");
        const body = await readJson(request);
        const studentId = String(body.studentId || "").trim();
        const busId = String(body.busId || "").trim();
        const stopId = String(body.stopId || "").trim();
        if (!studentId || !busId || !stopId) throw new HttpError(400, "Choose a student, bus, and scheduled stop.");
        const assignmentTargets = await database.prepare(`
          SELECT students.id AS studentId, transport_buses.id AS busId, transport_buses.route_id AS busRouteId,
                 transport_stops.id AS stopId, transport_stops.route_id AS stopRouteId
          FROM students
          JOIN transport_buses ON transport_buses.id = ? AND transport_buses.institution_id = students.institution_id
          JOIN transport_stops ON transport_stops.id = ? AND transport_stops.institution_id = students.institution_id
          WHERE students.id = ? AND students.institution_id = ? AND students.archived_at IS NULL
        `).get(busId, stopId, studentId, session.institution_id);
        if (!assignmentTargets) throw new HttpError(404, "Student, bus, or stop not found in this institution.");
        if (assignmentTargets.busRouteId !== assignmentTargets.stopRouteId) {
          throw new HttpError(400, "The selected stop does not belong to the selected bus route.");
        }
        await database.prepare(`
          INSERT INTO student_transport_assignments
            (student_id, institution_id, bus_id, stop_id, updated_by, updated_at)
          VALUES (?, ?, ?, ?, ?, ?)
          ON CONFLICT(student_id) DO UPDATE SET
            institution_id = excluded.institution_id,
            bus_id = excluded.bus_id,
            stop_id = excluded.stop_id,
            updated_by = excluded.updated_by,
            updated_at = excluded.updated_at
        `).run(studentId, session.institution_id, busId, stopId, session.user_id, Date.now());
        sendJson(response, 200, { assigned: true, studentId, busId, stopId });
        return;
      }

      const deleteTransportAssignment = route.match(/^DELETE \/api\/institution\/transport\/assignments\/([\da-f-]{36})$/i);
      if (deleteTransportAssignment) {
        ensureSameOrigin(request);
        const session = await findSession(database, request);
        requireRole(session, "institution");
        requireFeatures(session, "schoolOperations");
        const result = await database.prepare(`
          DELETE FROM student_transport_assignments
          WHERE student_id = ? AND institution_id = ?
        `).run(deleteTransportAssignment[1], session.institution_id);
        if (!result.changes) throw new HttpError(404, "Student transport assignment not found.");
        sendJson(response, 200, { unassigned: true });
        return;
      }

      const deleteTransportStop = route.match(/^DELETE \/api\/institution\/transport\/stops\/([\da-f-]{36})$/i);
      if (deleteTransportStop) {
        ensureSameOrigin(request);
        const session = await findSession(database, request);
        requireRole(session, "institution");
        requireFeatures(session, "schoolOperations");
        const stop = await database.prepare(`
          SELECT id FROM transport_stops WHERE id = ? AND institution_id = ?
        `).get(deleteTransportStop[1], session.institution_id);
        if (!stop) throw new HttpError(404, "Transport stop not found.");
        const assignment = await database.prepare(`
          SELECT student_id FROM student_transport_assignments
          WHERE stop_id = ? AND institution_id = ? LIMIT 1
        `).get(stop.id, session.institution_id);
        if (assignment) throw new HttpError(409, "Unassign students from this stop before deleting it.");
        await database.prepare(`DELETE FROM transport_stops WHERE id = ? AND institution_id = ?`)
          .run(stop.id, session.institution_id);
        sendJson(response, 200, { deleted: true });
        return;
      }

      const deleteTransportBus = route.match(/^DELETE \/api\/institution\/transport\/buses\/([\da-f-]{36})$/i);
      if (deleteTransportBus) {
        ensureSameOrigin(request);
        const session = await findSession(database, request);
        requireRole(session, "institution");
        requireFeatures(session, "schoolOperations");
        const bus = await database.prepare(`
          SELECT id FROM transport_buses WHERE id = ? AND institution_id = ?
        `).get(deleteTransportBus[1], session.institution_id);
        if (!bus) throw new HttpError(404, "Transport bus not found.");
        const assignment = await database.prepare(`
          SELECT student_id FROM student_transport_assignments
          WHERE bus_id = ? AND institution_id = ? LIMIT 1
        `).get(bus.id, session.institution_id);
        if (assignment) throw new HttpError(409, "Unassign students from this bus before deleting it.");
        await database.prepare(`DELETE FROM transport_buses WHERE id = ? AND institution_id = ?`)
          .run(bus.id, session.institution_id);
        sendJson(response, 200, { deleted: true });
        return;
      }

      const deleteTransportRoute = route.match(/^DELETE \/api\/institution\/transport\/routes\/([\da-f-]{36})$/i);
      if (deleteTransportRoute) {
        ensureSameOrigin(request);
        const session = await findSession(database, request);
        requireRole(session, "institution");
        requireFeatures(session, "schoolOperations");
        const transportRoute = await database.prepare(`
          SELECT id FROM transport_routes WHERE id = ? AND institution_id = ?
        `).get(deleteTransportRoute[1], session.institution_id);
        if (!transportRoute) throw new HttpError(404, "Transport route not found.");
        const bus = await database.prepare(`
          SELECT id FROM transport_buses WHERE route_id = ? AND institution_id = ? LIMIT 1
        `).get(transportRoute.id, session.institution_id);
        if (bus) throw new HttpError(409, "Delete or reassign this route's buses before deleting the route.");
        await database.prepare(`DELETE FROM transport_routes WHERE id = ? AND institution_id = ?`)
          .run(transportRoute.id, session.institution_id);
        sendJson(response, 200, { deleted: true });
        return;
      }

      if (route === "GET /api/institution/classes") {
        const session = await findSession(database, request);
        requireRole(session, "institution");
        const classes = await database.prepare(`
          SELECT classes.id, classes.name,
                 sections.id AS section_id, sections.name AS section_name,
                 sections.is_class_group AS is_class_group,
                 section_class_teachers.teacher_id AS class_teacher_id,
                 section_teacher.name AS class_teacher_name,
                 class_class_teachers.teacher_id AS direct_class_teacher_id,
                 direct_teacher.name AS direct_class_teacher_name,
                 COUNT(students.id) AS student_count
          FROM classes
          LEFT JOIN sections ON sections.class_id = classes.id AND sections.institution_id = classes.institution_id
            AND sections.archived_at IS NULL
          LEFT JOIN section_class_teachers ON section_class_teachers.section_id = sections.id
            AND section_class_teachers.institution_id = classes.institution_id
          LEFT JOIN institution_teachers AS section_teacher ON section_teacher.id = section_class_teachers.teacher_id
            AND section_teacher.institution_id = classes.institution_id
          LEFT JOIN class_class_teachers ON class_class_teachers.class_id = classes.id
            AND class_class_teachers.institution_id = classes.institution_id
          LEFT JOIN institution_teachers AS direct_teacher ON direct_teacher.id = class_class_teachers.teacher_id
            AND direct_teacher.institution_id = classes.institution_id
          LEFT JOIN students ON students.section_id = sections.id AND students.institution_id = classes.institution_id
            AND students.archived_at IS NULL
          WHERE classes.institution_id = ?
          GROUP BY classes.id, sections.id, sections.is_class_group, section_class_teachers.teacher_id, section_teacher.name,
                   class_class_teachers.teacher_id, direct_teacher.name
          ORDER BY classes.name COLLATE NOCASE, sections.name COLLATE NOCASE
        `).all(session.institution_id);
        const subjectAssignments = await database.prepare(`
          SELECT section_subject_teachers.section_id AS sectionId,
                 section_subject_teachers.subject,
                 section_subject_teachers.teacher_id AS teacherId,
                 institution_teachers.name AS teacherName
          FROM section_subject_teachers
          JOIN institution_teachers ON institution_teachers.id = section_subject_teachers.teacher_id
            AND institution_teachers.institution_id = section_subject_teachers.institution_id
          WHERE section_subject_teachers.institution_id = ?
          ORDER BY LOWER(section_subject_teachers.subject)
        `).all(session.institution_id);
        const assignmentsBySection = new Map();
        for (const assignment of subjectAssignments) {
          if (!assignmentsBySection.has(assignment.sectionId)) assignmentsBySection.set(assignment.sectionId, []);
          assignmentsBySection.get(assignment.sectionId).push({
            subject: assignment.subject,
            teacherId: assignment.teacherId,
            teacherName: assignment.teacherName
          });
        }
        const grouped = new Map();
        for (const row of classes) {
          if (!grouped.has(row.id)) grouped.set(row.id, {
            id: row.id,
            name: row.name,
            classTeacherId: row.direct_class_teacher_id || null,
            classTeacherName: row.direct_class_teacher_name || null,
            defaultSectionId: null,
            sections: []
          });
          if (row.section_id) {
            const schoolClass = grouped.get(row.id);
            if (row.is_class_group) schoolClass.defaultSectionId = row.section_id;
            schoolClass.sections.push({
              id: row.section_id,
              name: row.section_name,
              studentCount: row.student_count,
              classTeacherId: row.class_teacher_id || null,
              classTeacherName: row.class_teacher_name || null,
              subjectTeacherAssignments: assignmentsBySection.get(row.section_id) || []
            });
          }
        }
        sendJson(response, 200, {
          timeZone: process.env.SCHOOL_TIME_ZONE || "Asia/Kolkata",
          classes: [...grouped.values()]
        });
        return;
      }

      if (route === "GET /api/institution/class-overview") {
        const session = await findSession(database, request);
        requireRole(session, "institution");
        requireFeatures(session, "schoolOperations");
        sendJson(response, 200, await getInstitutionClassOverview(database, session));
        return;
      }

      const institutionTermMarksReadRoute = route.match(/^GET \/api\/institution\/sections\/([\da-f-]{36})\/term-marks$/i);
      if (institutionTermMarksReadRoute) {
        const session = await findSession(database, request);
        requireRole(session, "institution");
        requireFeatures(session, "schoolOperations");
        const sectionId = institutionTermMarksReadRoute[1];
        const section = await database.prepare(`
          SELECT id FROM sections
          WHERE id = ? AND institution_id = ? AND archived_at IS NULL
        `).get(sectionId, session.institution_id);
        if (!section) throw new HttpError(404, "Section not found.");
        const term = String(url.searchParams.get("term") || "").trim();
        if (!term || term.length > 80) throw new HttpError(400, "Enter a term name up to 80 characters.");
        const [gradebook, audit] = await Promise.all([
          getTeacherTermGradebook(database, session, sectionId, term),
          database.prepare(`
            SELECT teacher_term_mark_audit.id, teacher_term_mark_audit.action,
                   teacher_term_mark_audit.actor_type AS actorType,
                   teacher_term_mark_audit.student_id AS studentId,
                   teacher_term_mark_audit.subject,
                   students.name AS studentName,
                   teacher_term_mark_audit.previous_data AS previousData,
                   teacher_term_mark_audit.new_data AS newData,
                   teacher_term_mark_audit.reason,
                   teacher_term_mark_audit.occurred_at AS occurredAt,
                   CASE
                     WHEN teacher_term_mark_audit.actor_type = 'teacher' THEN institution_teachers.name
                     ELSE users.email
                   END AS actorName
            FROM teacher_term_mark_audit
            LEFT JOIN institution_teachers ON teacher_term_mark_audit.actor_type = 'teacher'
              AND institution_teachers.id = teacher_term_mark_audit.actor_id
            LEFT JOIN users ON teacher_term_mark_audit.actor_type = 'institution'
              AND users.id = teacher_term_mark_audit.actor_id
            LEFT JOIN students ON students.id = teacher_term_mark_audit.student_id
              AND students.institution_id = teacher_term_mark_audit.institution_id
            WHERE teacher_term_mark_audit.institution_id = ?
              AND teacher_term_mark_audit.section_id = ?
              AND teacher_term_mark_audit.term_key = ?
            ORDER BY teacher_term_mark_audit.occurred_at DESC
            LIMIT 100
          `).all(session.institution_id, sectionId, term.toLowerCase())
        ]);
        sendJson(response, 200, {
          gradebook,
          audit: audit.map((event) => ({
            ...event,
            actorName: event.actorName || (event.actorType === "teacher" ? "Former teacher" : "Former principal"),
            previousData: event.previousData ? JSON.parse(event.previousData) : null,
            newData: event.newData ? JSON.parse(event.newData) : null
          }))
        });
        return;
      }

      const institutionTermMarksStatusRoute = route.match(/^POST \/api\/institution\/sections\/([\da-f-]{36})\/term-marks\/status$/i);
      if (institutionTermMarksStatusRoute) {
        ensureSameOrigin(request);
        const session = await findSession(database, request);
        requireRole(session, "institution");
        requireFeatures(session, "schoolOperations");
        const sectionId = institutionTermMarksStatusRoute[1];
        const body = await readJson(request);
        const term = String(body.term || "").trim();
        const action = String(body.action || "").trim().toLowerCase();
        const reason = String(body.reason || "").trim();
        if (!term || term.length > 80 || !["lock", "unlock"].includes(action)) {
          throw new HttpError(400, "Choose a valid term and approval action.");
        }
        if (reason.length > 500 || (action === "unlock" && reason.length < 5)) {
          throw new HttpError(400, "Enter an unlock reason between 5 and 500 characters.");
        }
        const timestamp = Date.now();
        await database.transaction(async (transactionDatabase) => {
          const section = await transactionDatabase.prepare(`
            SELECT id FROM sections
            WHERE id = ? AND institution_id = ? AND archived_at IS NULL
          `).get(sectionId, session.institution_id);
          if (!section) throw new HttpError(404, "Section not found.");
          const termState = await transactionDatabase.prepare(`
            SELECT status FROM teacher_terms
            WHERE institution_id = ? AND section_id = ? AND term_key = ?
          `).get(session.institution_id, sectionId, term.toLowerCase());
          if (!termState) throw new HttpError(409, "Submit term results before reviewing or locking them.");
          if (action === "lock") {
            if (termState.status === "locked") throw new HttpError(409, "This term is already finalized.");
            const gradebook = await getTeacherTermGradebook(transactionDatabase, session, sectionId, term);
            if (!gradebook.allSubjectsComplete) {
              throw new HttpError(409, "Complete every expected subject for every active student before finalizing.");
            }
            await transactionDatabase.prepare(`
              UPDATE teacher_terms
              SET status = 'locked', locked_by = ?, lock_reason = ?, locked_at = ?, updated_at = ?
              WHERE institution_id = ? AND section_id = ? AND term_key = ?
            `).run(session.user_id, reason, timestamp, timestamp, session.institution_id, sectionId, term.toLowerCase());
          } else {
            if (termState.status !== "locked") throw new HttpError(409, "This term is not finalized.");
            await transactionDatabase.prepare(`
              UPDATE teacher_terms
              SET status = 'draft', locked_by = NULL, lock_reason = '', locked_at = NULL, updated_at = ?
              WHERE institution_id = ? AND section_id = ? AND term_key = ?
            `).run(timestamp, session.institution_id, sectionId, term.toLowerCase());
          }
          await transactionDatabase.prepare(`
            INSERT INTO teacher_term_mark_audit
              (id, institution_id, section_id, term, term_key, action, actor_type, actor_id,
               previous_data, new_data, reason, occurred_at)
            VALUES (?, ?, ?, ?, ?, ?, 'institution', ?, ?, ?, ?, ?)
          `).run(randomUUID(), session.institution_id, sectionId, term, term.toLowerCase(),
            action === "lock" ? "term_locked" : "term_unlocked", session.user_id,
            JSON.stringify({ status: termState.status }),
            JSON.stringify({ status: action === "lock" ? "locked" : "draft" }),
            reason, timestamp);
        });
        sendJson(response, 200, {
          gradebook: await getTeacherTermGradebook(database, session, sectionId, term)
        });
        return;
      }

      const institutionAttendanceReadRoute = route.match(/^GET \/api\/institution\/sections\/([\da-f-]{36})\/attendance$/i);
      if (institutionAttendanceReadRoute) {
        const session = await findSession(database, request);
        requireRole(session, "institution");
        requireFeatures(session, "schoolOperations");
        const sectionId = institutionAttendanceReadRoute[1];
        const attendanceDate = String(url.searchParams.get("date") || "");
        const parsedDate = new Date(`${attendanceDate}T00:00:00Z`);
        const today = dateInTimeZone(Date.now(), process.env.SCHOOL_TIME_ZONE || "Asia/Kolkata");
        if (!/^\d{4}-\d{2}-\d{2}$/.test(attendanceDate) || !Number.isFinite(parsedDate.getTime())
          || parsedDate.toISOString().slice(0, 10) !== attendanceDate || attendanceDate > today) {
          throw new HttpError(400, "Choose a valid attendance date that is not in the future.");
        }
        const section = await database.prepare(`
          SELECT sections.id, classes.name AS className, sections.name AS sectionName
          FROM sections
          JOIN classes ON classes.id = sections.class_id AND classes.institution_id = sections.institution_id
          WHERE sections.id = ? AND sections.institution_id = ?
            AND sections.archived_at IS NULL
        `).get(sectionId, session.institution_id);
        if (!section) throw new HttpError(404, "Section not found.");
        const [students, register, events] = await Promise.all([
          database.prepare(`
            SELECT students.id, students.student_id AS studentId, students.name,
                   teacher_attendance_records.status, teacher_attendance_records.note
            FROM students
            LEFT JOIN teacher_attendance_records
              ON teacher_attendance_records.institution_id = students.institution_id
              AND teacher_attendance_records.section_id = students.section_id
              AND teacher_attendance_records.student_id = students.id
              AND teacher_attendance_records.attendance_date = ?
            WHERE students.institution_id = ? AND students.section_id = ? AND students.archived_at IS NULL
            ORDER BY LOWER(students.name), LOWER(students.student_id)
          `).all(attendanceDate, session.institution_id, sectionId),
          database.prepare(`
            SELECT status, submitted_by AS submittedBy, submitted_at AS submittedAt,
                   locked_by AS lockedBy, locked_at AS lockedAt
            FROM teacher_attendance_registers
            WHERE institution_id = ? AND section_id = ? AND attendance_date = ?
          `).get(session.institution_id, sectionId, attendanceDate),
          database.prepare(`
            SELECT teacher_attendance_register_events.action, teacher_attendance_register_events.actor_type AS actorType,
                   teacher_attendance_register_events.reason, teacher_attendance_register_events.occurred_at AS occurredAt,
                   teacher_attendance_register_events.actor_id AS actorId,
                   COALESCE(institution_teachers.name, users.email, 'Former staff') AS actorName
            FROM teacher_attendance_register_events
            LEFT JOIN institution_teachers
              ON teacher_attendance_register_events.actor_type = 'teacher'
              AND institution_teachers.id = teacher_attendance_register_events.actor_id
            LEFT JOIN users
              ON teacher_attendance_register_events.actor_type = 'institution'
              AND users.id = teacher_attendance_register_events.actor_id
            WHERE teacher_attendance_register_events.institution_id = ?
              AND teacher_attendance_register_events.section_id = ?
              AND teacher_attendance_register_events.attendance_date = ?
            ORDER BY teacher_attendance_register_events.occurred_at DESC, teacher_attendance_register_events.id DESC
          `).all(session.institution_id, sectionId, attendanceDate)
        ]);
        sendJson(response, 200, {
          section,
          attendanceDate,
          students,
          register: register || { status: "draft", submittedBy: null, submittedAt: null, lockedBy: null, lockedAt: null },
          events
        });
        return;
      }

      if (route === "GET /api/institution/pilot-readiness") {
        const session = await findSession(database, request);
        requireRole(session, "institution");
        requireFeatures(session, "schoolOperations");
        const savedGates = await database.prepare(`
          SELECT institution_pilot_readiness.gate_key AS gateKey,
                 institution_pilot_readiness.status,
                 institution_pilot_readiness.evidence_note AS evidenceNote,
                 institution_pilot_readiness.updated_at AS updatedAt,
                 users.email AS updatedBy
          FROM institution_pilot_readiness
          LEFT JOIN users ON users.id = institution_pilot_readiness.updated_by
          WHERE institution_pilot_readiness.institution_id = ?
        `).all(session.institution_id);
        const events = await database.prepare(`
          SELECT institution_pilot_readiness_events.gate_key AS gateKey,
                 institution_pilot_readiness_events.previous_status AS previousStatus,
                 institution_pilot_readiness_events.new_status AS status,
                 institution_pilot_readiness_events.evidence_note AS evidenceNote,
                 institution_pilot_readiness_events.occurred_at AS occurredAt,
                 COALESCE(users.email, 'Former staff') AS actor
          FROM institution_pilot_readiness_events
          LEFT JOIN users ON users.id = institution_pilot_readiness_events.actor_id
          WHERE institution_pilot_readiness_events.institution_id = ?
          ORDER BY institution_pilot_readiness_events.occurred_at DESC,
                   institution_pilot_readiness_events.id DESC
          LIMIT 100
        `).all(session.institution_id);
        const savedByKey = new Map(savedGates.map((gate) => [gate.gateKey, gate]));
        sendJson(response, 200, {
          gates: PILOT_READINESS_GATES.map((gate) => {
            const saved = savedByKey.get(gate.key);
            return {
              ...gate,
              status: saved?.status || "pending",
              evidenceNote: saved?.evidenceNote || "",
              updatedAt: saved?.updatedAt || null,
              updatedBy: saved?.updatedBy || null,
              events: events.filter((event) => event.gateKey === gate.key).slice(0, 20)
            };
          })
        });
        return;
      }

      const pilotReadinessRoute = route.match(/^PUT \/api\/institution\/pilot-readiness\/([a-z-]+)$/);
      if (pilotReadinessRoute) {
        ensureSameOrigin(request);
        const session = await findSession(database, request);
        requireRole(session, "institution");
        requireFeatures(session, "schoolOperations");
        const gate = PILOT_READINESS_GATES.find((item) => item.key === pilotReadinessRoute[1]);
        if (!gate) throw new HttpError(404, "Pilot readiness gate not found.");
        const body = await readJson(request);
        const status = String(body.status || "").trim();
        const evidenceNote = String(body.evidenceNote || "").trim();
        if (!["pending", "verified"].includes(status)) {
          throw new HttpError(400, "Choose pending or verified for the pilot gate.");
        }
        if (evidenceNote.length < 10 || evidenceNote.length > 500) {
          throw new HttpError(400, "Add an evidence or next-action note between 10 and 500 characters.");
        }
        const timestamp = Date.now();
        await database.transaction(async (transactionDatabase) => {
          const current = await transactionDatabase.prepare(`
            SELECT status, evidence_note AS evidenceNote, updated_at AS updatedAt
            FROM institution_pilot_readiness
            WHERE institution_id = ? AND gate_key = ?
          `).get(session.institution_id, gate.key);
          if (current?.status === status && current.evidenceNote === evidenceNote) return;
          const occurredAt = Math.max(timestamp, Number(current?.updatedAt || 0) + 1);
          await transactionDatabase.prepare(`
            INSERT INTO institution_pilot_readiness
              (institution_id, gate_key, status, evidence_note, updated_by, updated_at)
            VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT (institution_id, gate_key) DO UPDATE SET
              status = excluded.status,
              evidence_note = excluded.evidence_note,
              updated_by = excluded.updated_by,
              updated_at = excluded.updated_at
          `).run(session.institution_id, gate.key, status, evidenceNote, session.user_id, occurredAt);
          await transactionDatabase.prepare(`
            INSERT INTO institution_pilot_readiness_events
              (id, institution_id, gate_key, previous_status, new_status, evidence_note, actor_id, occurred_at)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
          `).run(randomUUID(), session.institution_id, gate.key, current?.status || null, status,
            evidenceNote, session.user_id, occurredAt);
        });
        sendJson(response, 200, { key: gate.key, status, evidenceNote });
        return;
      }

      if (route === "GET /api/institution/attendance-registers") {
        const session = await findSession(database, request);
        requireRole(session, "institution");
        requireFeatures(session, "schoolOperations");
        const attendanceDate = String(url.searchParams.get("date")
          || dateInTimeZone(Date.now(), process.env.SCHOOL_TIME_ZONE || "Asia/Kolkata"));
        const parsedDate = new Date(`${attendanceDate}T00:00:00Z`);
        const today = dateInTimeZone(Date.now(), process.env.SCHOOL_TIME_ZONE || "Asia/Kolkata");
        if (!/^\d{4}-\d{2}-\d{2}$/.test(attendanceDate) || !Number.isFinite(parsedDate.getTime())
          || parsedDate.toISOString().slice(0, 10) !== attendanceDate || attendanceDate > today) {
          throw new HttpError(400, "Choose a valid attendance date that is not in the future.");
        }
        const registers = await database.prepare(`
          SELECT teacher_attendance_registers.section_id AS sectionId,
                 classes.name AS className, sections.name AS sectionName,
                 COALESCE(institution_teachers.name, 'Former teacher') AS teacherName,
                 teacher_attendance_registers.submitted_at AS submittedAt,
                 (SELECT COUNT(*) FROM students
                  WHERE students.institution_id = teacher_attendance_registers.institution_id
                    AND students.section_id = teacher_attendance_registers.section_id
                    AND students.archived_at IS NULL) AS studentCount,
                 (SELECT COUNT(*) FROM teacher_attendance_records
                  JOIN students ON students.id = teacher_attendance_records.student_id
                    AND students.institution_id = teacher_attendance_records.institution_id
                    AND students.section_id = teacher_attendance_records.section_id
                    AND students.archived_at IS NULL
                  WHERE teacher_attendance_records.institution_id = teacher_attendance_registers.institution_id
                    AND teacher_attendance_records.section_id = teacher_attendance_registers.section_id
                    AND teacher_attendance_records.attendance_date = teacher_attendance_registers.attendance_date) AS recordedCount
          FROM teacher_attendance_registers
          JOIN sections ON sections.id = teacher_attendance_registers.section_id
            AND sections.institution_id = teacher_attendance_registers.institution_id
            AND sections.archived_at IS NULL
          JOIN classes ON classes.id = sections.class_id AND classes.institution_id = sections.institution_id
          LEFT JOIN institution_teachers
            ON institution_teachers.id = teacher_attendance_registers.submitted_by
          WHERE teacher_attendance_registers.institution_id = ?
            AND teacher_attendance_registers.attendance_date = ?
            AND teacher_attendance_registers.status = 'submitted'
          ORDER BY teacher_attendance_registers.submitted_at, LOWER(classes.name), LOWER(sections.name)
        `).all(session.institution_id, attendanceDate);
        sendJson(response, 200, { attendanceDate, registers });
        return;
      }

      const institutionAttendanceStatusRoute = route.match(/^POST \/api\/institution\/sections\/([\da-f-]{36})\/attendance\/status$/i);
      if (institutionAttendanceStatusRoute) {
        ensureSameOrigin(request);
        const session = await findSession(database, request);
        requireRole(session, "institution");
        requireFeatures(session, "schoolOperations");
        const sectionId = institutionAttendanceStatusRoute[1];
        const body = await readJson(request);
        const attendanceDate = String(body.date || "");
        const action = String(body.action || "").trim().toLowerCase();
        const reason = String(body.reason || "").trim();
        const parsedDate = new Date(`${attendanceDate}T00:00:00Z`);
        const today = dateInTimeZone(Date.now(), process.env.SCHOOL_TIME_ZONE || "Asia/Kolkata");
        if (!/^\d{4}-\d{2}-\d{2}$/.test(attendanceDate) || !Number.isFinite(parsedDate.getTime())
          || parsedDate.toISOString().slice(0, 10) !== attendanceDate || attendanceDate > today
          || !["lock", "reopen"].includes(action)) {
          throw new HttpError(400, "Choose a valid attendance date and approval action.");
        }
        if (reason.length > 500 || (action === "reopen" && reason.length < 5)) {
          throw new HttpError(400, "Enter a reopening reason between 5 and 500 characters.");
        }
        const timestamp = Date.now();
        await database.transaction(async (transactionDatabase) => {
          const section = await transactionDatabase.prepare(`
            SELECT id FROM sections
            WHERE id = ? AND institution_id = ? AND archived_at IS NULL
          `).get(sectionId, session.institution_id);
          if (!section) throw new HttpError(404, "Section not found.");
          const register = await transactionDatabase.prepare(`
            SELECT status FROM teacher_attendance_registers
            WHERE institution_id = ? AND section_id = ? AND attendance_date = ?
          `).get(session.institution_id, sectionId, attendanceDate);
          if (!register) throw new HttpError(409, "The class teacher must submit this attendance register before review.");
          if (action === "lock") {
            if (register.status !== "submitted") throw new HttpError(409, "Only a submitted attendance register can be locked.");
            const counts = await transactionDatabase.prepare(`
              SELECT COUNT(*) AS total,
                     SUM(CASE WHEN teacher_attendance_records.student_id IS NOT NULL THEN 1 ELSE 0 END) AS recorded
              FROM students
              LEFT JOIN teacher_attendance_records
                ON teacher_attendance_records.institution_id = students.institution_id
                AND teacher_attendance_records.section_id = students.section_id
                AND teacher_attendance_records.student_id = students.id
                AND teacher_attendance_records.attendance_date = ?
              WHERE students.institution_id = ? AND students.section_id = ? AND students.archived_at IS NULL
            `).get(attendanceDate, session.institution_id, sectionId);
            if (!counts.total || counts.recorded !== counts.total) {
              throw new HttpError(409, "Every active student must have a reviewed attendance status before the register can be locked.");
            }
            const updated = await transactionDatabase.prepare(`
              UPDATE teacher_attendance_registers
              SET status = 'locked', locked_by = ?, locked_at = ?, updated_at = ?
              WHERE institution_id = ? AND section_id = ? AND attendance_date = ? AND status = 'submitted'
            `).run(session.user_id, timestamp, timestamp, session.institution_id, sectionId, attendanceDate);
            if (!updated.changes) throw new HttpError(409, "This attendance register has changed. Reload it before approving.");
          } else {
            if (register.status !== "locked") throw new HttpError(409, "Only a locked attendance register can be reopened.");
            const updated = await transactionDatabase.prepare(`
              UPDATE teacher_attendance_registers
              SET status = 'draft', submitted_by = NULL, submitted_at = NULL,
                  locked_by = NULL, locked_at = NULL, updated_at = ?
              WHERE institution_id = ? AND section_id = ? AND attendance_date = ? AND status = 'locked'
            `).run(timestamp, session.institution_id, sectionId, attendanceDate);
            if (!updated.changes) throw new HttpError(409, "This attendance register has changed. Reload it before reopening.");
          }
          await transactionDatabase.prepare(`
            INSERT INTO teacher_attendance_register_events
              (id, institution_id, section_id, attendance_date, action, actor_type, actor_id, reason, occurred_at)
            VALUES (?, ?, ?, ?, ?, 'institution', ?, ?, ?)
          `).run(randomUUID(), session.institution_id, sectionId, attendanceDate,
            action === "lock" ? "locked" : "reopened", session.user_id, reason, timestamp);
        });
        sendJson(response, 200, { attendanceDate, status: action === "lock" ? "locked" : "draft" });
        return;
      }

      if (route === "GET /api/institution/teachers") {
        const session = await findSession(database, request);
        requireRole(session, "institution");
        const teachers = await database.prepare(`
          SELECT institution_teachers.id, institution_teachers.name,
                 teacher_accounts.email,
                 CASE WHEN teacher_accounts.password_hash IS NULL THEN 0 ELSE 1 END AS account_active,
                 COUNT(DISTINCT section_class_teachers.section_id) AS assigned_section_count,
                 COUNT(DISTINCT class_class_teachers.class_id) AS assigned_class_count,
                 (SELECT COUNT(*) FROM section_subject_teachers
                  WHERE section_subject_teachers.teacher_id = institution_teachers.id
                    AND section_subject_teachers.institution_id = institution_teachers.institution_id) AS assigned_subject_count
          FROM institution_teachers
          LEFT JOIN teacher_accounts ON teacher_accounts.teacher_id = institution_teachers.id
          LEFT JOIN section_class_teachers ON section_class_teachers.teacher_id = institution_teachers.id
            AND section_class_teachers.institution_id = institution_teachers.institution_id
          LEFT JOIN class_class_teachers ON class_class_teachers.teacher_id = institution_teachers.id
            AND class_class_teachers.institution_id = institution_teachers.institution_id
          WHERE institution_teachers.institution_id = ?
          GROUP BY institution_teachers.id, teacher_accounts.email, teacher_accounts.password_hash
          ORDER BY institution_teachers.name COLLATE NOCASE
        `).all(session.institution_id);
        sendJson(response, 200, {
          teachers: teachers.map((teacher) => ({
            id: teacher.id,
            name: teacher.name,
            email: teacher.email,
            accountActive: Boolean(teacher.account_active),
            assignedSectionCount: teacher.assigned_section_count,
            assignedClassCount: teacher.assigned_class_count,
            assignedSubjectCount: teacher.assigned_subject_count
          }))
        });
        return;
      }

      if (route === "POST /api/institution/teachers") {
        ensureSameOrigin(request);
        const session = await findSession(database, request);
        requireRole(session, "institution");
        const body = await readJson(request);
        const name = String(body.name || "").trim();
        const email = normalizeEmail(body.email);
        if (name.length < 1 || name.length > 120) throw new HttpError(400, "Teacher name must be between 1 and 120 characters.");
        if (!isValidEmail(email)) throw new HttpError(400, "Enter a valid teacher email address.");
        const id = randomUUID();
        const setup = await database.transaction(async (transactionDatabase) => {
          await transactionDatabase.prepare("INSERT INTO institution_teachers (id, institution_id, name) VALUES (?, ?, ?)")
            .run(id, session.institution_id, name);
          await transactionDatabase.prepare("INSERT INTO teacher_accounts (teacher_id, email) VALUES (?, ?)")
            .run(id, email);
          return createTeacherSetupToken(transactionDatabase, id);
        }).catch((error) => {
          if (isUniqueConstraintError(error)) throw new HttpError(409, "That teacher name or email is already in use.");
          throw error;
        });
        sendJson(response, 201, {
          teacher: { id, name, email, accountActive: false, assignedSectionCount: 0, assignedClassCount: 0 },
          setupToken: setup.token,
          setupExpiresAt: setup.expiresAt
        });
        return;
      }

      const updateTeacherRoute = route.match(/^PATCH \/api\/institution\/teachers\/([\da-f-]{36})$/i);
      if (updateTeacherRoute) {
        ensureSameOrigin(request);
        const session = await findSession(database, request);
        requireRole(session, "institution");
        const body = await readJson(request);
        const name = String(body.name || "").trim();
        if (name.length < 1 || name.length > 120) throw new HttpError(400, "Teacher name must be between 1 and 120 characters.");
        const existing = await database.prepare(`
          SELECT institution_teachers.id, teacher_accounts.email
          FROM institution_teachers
          LEFT JOIN teacher_accounts ON teacher_accounts.teacher_id = institution_teachers.id
          WHERE institution_teachers.id = ? AND institution_teachers.institution_id = ?
        `)
          .get(updateTeacherRoute[1], session.institution_id);
        if (!existing) throw new HttpError(404, "Teacher not found.");
        const email = normalizeEmail(body.email || existing.email);
        if (!isValidEmail(email)) throw new HttpError(400, "Enter a valid teacher email address.");
        let setup = null;
        try {
          await database.transaction(async (transactionDatabase) => {
            await transactionDatabase.prepare("UPDATE institution_teachers SET name = ? WHERE id = ? AND institution_id = ?")
              .run(name, updateTeacherRoute[1], session.institution_id);
            if (!existing.email) {
              await transactionDatabase.prepare("INSERT INTO teacher_accounts (teacher_id, email) VALUES (?, ?)")
                .run(existing.id, email);
              setup = await createTeacherSetupToken(transactionDatabase, existing.id);
            } else if (existing.email.toLowerCase() !== email) {
              await transactionDatabase.prepare("UPDATE teacher_accounts SET email = ?, password_hash = NULL WHERE teacher_id = ?")
                .run(email, existing.id);
              await transactionDatabase.prepare("DELETE FROM teacher_sessions WHERE teacher_id = ?").run(existing.id);
              setup = await createTeacherSetupToken(transactionDatabase, existing.id);
            }
          });
        } catch (error) {
          if (isUniqueConstraintError(error)) throw new HttpError(409, "That teacher name or email is already in use.");
          throw error;
        }
        sendJson(response, 200, {
          teacher: { id: updateTeacherRoute[1], name, email, accountActive: !setup },
          ...(setup ? { setupToken: setup.token, setupExpiresAt: setup.expiresAt } : {})
        });
        return;
      }

      const teacherInviteRoute = route.match(/^POST \/api\/institution\/teachers\/([\da-f-]{36})\/invite$/i);
      if (teacherInviteRoute) {
        ensureSameOrigin(request);
        const session = await findSession(database, request);
        requireRole(session, "institution");
        const teacher = await database.prepare(`
          SELECT institution_teachers.id FROM institution_teachers
          JOIN teacher_accounts ON teacher_accounts.teacher_id = institution_teachers.id
          WHERE institution_teachers.id = ? AND institution_teachers.institution_id = ?
        `).get(teacherInviteRoute[1], session.institution_id);
        if (!teacher) throw new HttpError(404, "Teacher not found.");
        const setup = await createTeacherSetupToken(database, teacher.id);
        sendJson(response, 200, { setupToken: setup.token, setupExpiresAt: setup.expiresAt });
        return;
      }

      const deleteTeacherRoute = route.match(/^DELETE \/api\/institution\/teachers\/([\da-f-]{36})$/i);
      if (deleteTeacherRoute) {
        ensureSameOrigin(request);
        const session = await findSession(database, request);
        requireRole(session, "institution");
        const result = await database.transaction(async (transactionDatabase) => {
          const teacher = await transactionDatabase.prepare(`
            SELECT id FROM institution_teachers WHERE id = ? AND institution_id = ?
          `).get(deleteTeacherRoute[1], session.institution_id);
          if (!teacher) throw new HttpError(404, "Teacher not found.");
          const assigned = await transactionDatabase.prepare(`
            SELECT
              (SELECT COUNT(*) FROM section_class_teachers WHERE teacher_id = ? AND institution_id = ?) AS section_count,
              (SELECT COUNT(*) FROM class_class_teachers WHERE teacher_id = ? AND institution_id = ?) AS class_count
          `).get(teacher.id, session.institution_id, teacher.id, session.institution_id);
          await transactionDatabase.prepare("DELETE FROM institution_teachers WHERE id = ? AND institution_id = ?")
            .run(teacher.id, session.institution_id);
          return assigned;
        });
        sendJson(response, 200, {
          deleted: true,
          unassignedSectionCount: result.section_count,
          unassignedClassCount: result.class_count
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
        const groupId = randomUUID();
        try {
          await database.transaction(async (transactionDatabase) => {
            await transactionDatabase.prepare("INSERT INTO classes (id, institution_id, name) VALUES (?, ?, ?)")
              .run(id, session.institution_id, name);
            await transactionDatabase.prepare(`
              INSERT INTO sections (id, institution_id, class_id, name, is_class_group)
              VALUES (?, ?, ?, ?, 1)
            `).run(groupId, session.institution_id, id, "General");
          });
        } catch (error) {
          if (isUniqueConstraintError(error)) throw new HttpError(409, "That class already exists.");
          throw error;
        }
        sendJson(response, 201, {
          class: {
            id,
            name,
            defaultSectionId: groupId,
            classTeacherId: null,
            sections: [{ id: groupId, name: "General", studentCount: 0, classTeacherId: null }]
          }
        });
        return;
      }

      const classTeacherRoute = route.match(/^PUT \/api\/institution\/classes\/([\da-f-]{36})\/class-teacher$/i);
      if (classTeacherRoute) {
        ensureSameOrigin(request);
        const session = await findSession(database, request);
        requireRole(session, "institution");
        const body = await readJson(request);
        const teacherId = body.teacherId === null || body.teacherId === ""
          ? null
          : typeof body.teacherId === "string" ? body.teacherId.trim() : "";
        if (teacherId === "") throw new HttpError(400, "Choose a teacher or clear the assignment.");
        const teacher = await database.transaction(async (transactionDatabase) => {
          const schoolClass = await transactionDatabase.prepare(`
            SELECT id FROM classes WHERE id = ? AND institution_id = ?
          `).get(classTeacherRoute[1], session.institution_id);
          if (!schoolClass) throw new HttpError(404, "Class not found.");
          const group = await findClassGroup(transactionDatabase, session.institution_id, schoolClass.id);
          if (!group) throw new HttpError(409, "This class does not have an active class record.");
          if (!teacherId) {
            await transactionDatabase.prepare(`
              DELETE FROM class_class_teachers WHERE class_id = ? AND institution_id = ?
            `).run(schoolClass.id, session.institution_id);
            await transactionDatabase.prepare(`
              DELETE FROM section_class_teachers WHERE section_id = ? AND institution_id = ?
            `).run(group.id, session.institution_id);
            return null;
          }
          const selectedTeacher = await transactionDatabase.prepare(`
            SELECT id, name FROM institution_teachers WHERE id = ? AND institution_id = ?
          `).get(teacherId, session.institution_id);
          if (!selectedTeacher) throw new HttpError(404, "Teacher not found.");
          await transactionDatabase.prepare(`
            INSERT INTO class_class_teachers (class_id, institution_id, teacher_id)
            VALUES (?, ?, ?)
            ON CONFLICT(class_id) DO UPDATE SET
              institution_id = excluded.institution_id,
              teacher_id = excluded.teacher_id,
              assigned_at = CURRENT_TIMESTAMP
          `).run(schoolClass.id, session.institution_id, selectedTeacher.id);
          await transactionDatabase.prepare(`
            INSERT INTO section_class_teachers (section_id, institution_id, teacher_id)
            VALUES (?, ?, ?)
            ON CONFLICT(section_id) DO UPDATE SET
              institution_id = excluded.institution_id,
              teacher_id = excluded.teacher_id,
              assigned_at = CURRENT_TIMESTAMP
          `).run(group.id, session.institution_id, selectedTeacher.id);
          return selectedTeacher;
        });
        sendJson(response, 200, { classId: classTeacherRoute[1], teacher });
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
          const archivedSections = await transactionDatabase.prepare(`
            SELECT id FROM sections
            WHERE institution_id = ? AND class_id = ? AND is_class_group = 0 AND archived_at IS NOT NULL
            LIMIT 1
          `).get(session.institution_id, schoolClass.id);
          if (archivedSections) {
            throw new HttpError(409, "This class has archived section records that must be preserved and cannot be deleted.");
          }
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
        let section;
        try {
          section = await database.transaction(async (transactionDatabase) => {
            const schoolClass = await transactionDatabase.prepare("SELECT id FROM classes WHERE id = ? AND institution_id = ?")
              .get(createSectionRoute[1], session.institution_id);
            if (!schoolClass) throw new HttpError(404, "Class not found.");
            const id = randomUUID();
            let classTeacherId = null;
            const existingSection = await transactionDatabase.prepare(`
              SELECT id FROM sections WHERE class_id = ? AND institution_id = ? AND archived_at IS NULL LIMIT 1
            `).get(schoolClass.id, session.institution_id);
            const classTeacher = existingSection ? null : await transactionDatabase.prepare(`
              SELECT teacher_id FROM class_class_teachers WHERE class_id = ? AND institution_id = ?
            `).get(schoolClass.id, session.institution_id);
            await transactionDatabase.prepare("INSERT INTO sections (id, institution_id, class_id, name) VALUES (?, ?, ?, ?)")
              .run(id, session.institution_id, schoolClass.id, name);
            if (classTeacher) {
              classTeacherId = classTeacher.teacher_id;
              await transactionDatabase.prepare(`
                INSERT INTO section_class_teachers (section_id, institution_id, teacher_id)
                VALUES (?, ?, ?)
              `).run(id, session.institution_id, classTeacherId);
              await transactionDatabase.prepare("DELETE FROM class_class_teachers WHERE class_id = ? AND institution_id = ?")
                .run(schoolClass.id, session.institution_id);
            }
            return { id, classId: schoolClass.id, name, studentCount: 0, classTeacherId };
          });
        } catch (error) {
          if (isUniqueConstraintError(error)) throw new HttpError(409, "That section already exists in this class.");
          throw error;
        }
        sendJson(response, 201, { section });
        return;
      }

      const updateSectionRoute = route.match(/^PATCH \/api\/institution\/classes\/([\da-f-]{36})\/sections\/([\da-f-]{36})$/i);
      if (updateSectionRoute) {
        ensureSameOrigin(request);
        const session = await findSession(database, request);
        requireRole(session, "institution");
        const name = String((await readJson(request)).name || "").trim();
        if (name.length < 1 || name.length > 80) throw new HttpError(400, "Section name must be between 1 and 80 characters.");
        const section = await database.prepare("        SELECT id FROM sections WHERE id = ? AND class_id = ? AND institution_id = ? AND archived_at IS NULL")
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
          const section = await transactionDatabase.prepare("SELECT id, is_class_group FROM sections WHERE id = ? AND class_id = ? AND institution_id = ? AND archived_at IS NULL")
            .get(deleteSectionRoute[2], deleteSectionRoute[1], session.institution_id);
          if (!section) throw new HttpError(404, "Section not found.");
          if (section.is_class_group) throw new HttpError(409, "The General section cannot be deleted.");
          const referenced = await transactionDatabase.prepare(`
            SELECT id FROM students WHERE institution_id = ? AND section_id = ?
            UNION ALL
            SELECT id FROM student_enrollments WHERE institution_id = ? AND section_id = ?
            LIMIT 1
          `).get(session.institution_id, section.id, session.institution_id, section.id);
          if (referenced) throw new HttpError(409, "Students or preserved enrollment history still reference this section. Move students first; historical records are retained.");
          const remainingSections = await transactionDatabase.prepare(`
            SELECT COUNT(*) AS section_count FROM sections
            WHERE class_id = ? AND institution_id = ? AND archived_at IS NULL
          `).get(deleteSectionRoute[1], session.institution_id);
          const classTeacher = Number(remainingSections.section_count) === 1
            ? await transactionDatabase.prepare(`
              SELECT teacher_id FROM section_class_teachers
              WHERE section_id = ? AND institution_id = ?
            `).get(section.id, session.institution_id)
            : null;
          await transactionDatabase.prepare("DELETE FROM timetable_periods WHERE institution_id = ? AND section_id = ?")
            .run(session.institution_id, section.id);
          await transactionDatabase.prepare("DELETE FROM sections WHERE id = ? AND class_id = ? AND institution_id = ?")
            .run(section.id, deleteSectionRoute[1], session.institution_id);
          if (classTeacher) {
            await transactionDatabase.prepare(`
              INSERT INTO class_class_teachers (class_id, institution_id, teacher_id)
              VALUES (?, ?, ?)
              ON CONFLICT(class_id) DO UPDATE SET
                institution_id = excluded.institution_id,
                teacher_id = excluded.teacher_id,
                assigned_at = CURRENT_TIMESTAMP
            `).run(deleteSectionRoute[1], session.institution_id, classTeacher.teacher_id);
          }
        });
        sendJson(response, 200, { deleted: true });
        return;
      }

      const sectionTeacherRoute = route.match(/^PUT \/api\/institution\/sections\/([\da-f-]{36})\/class-teacher$/i);
      if (sectionTeacherRoute) {
        ensureSameOrigin(request);
        const session = await findSession(database, request);
        requireRole(session, "institution");
        const body = await readJson(request);
        const teacherId = body.teacherId === null || body.teacherId === ""
          ? null
          : typeof body.teacherId === "string" ? body.teacherId.trim() : "";
        if (teacherId === "") throw new HttpError(400, "Choose a teacher or clear the assignment.");
        const teacher = await database.transaction(async (transactionDatabase) => {
          const section = await transactionDatabase.prepare(`
            SELECT id FROM sections
            WHERE id = ? AND institution_id = ? AND archived_at IS NULL
          `).get(sectionTeacherRoute[1], session.institution_id);
          if (!section) throw new HttpError(404, "Section not found.");
          if (!teacherId) {
            await transactionDatabase.prepare(`
              DELETE FROM section_class_teachers WHERE section_id = ? AND institution_id = ?
            `).run(section.id, session.institution_id);
            return null;
          }
          const selectedTeacher = await transactionDatabase.prepare(`
            SELECT id, name FROM institution_teachers WHERE id = ? AND institution_id = ?
          `).get(teacherId, session.institution_id);
          if (!selectedTeacher) throw new HttpError(404, "Teacher not found.");
          await transactionDatabase.prepare(`
            INSERT INTO section_class_teachers (section_id, institution_id, teacher_id)
            VALUES (?, ?, ?)
            ON CONFLICT(section_id) DO UPDATE SET
              institution_id = excluded.institution_id,
              teacher_id = excluded.teacher_id,
              assigned_at = CURRENT_TIMESTAMP
          `).run(section.id, session.institution_id, selectedTeacher.id);
          return selectedTeacher;
        });
        sendJson(response, 200, { sectionId: sectionTeacherRoute[1], teacher });
        return;
      }

      const sectionSubjectTeacherRoute = route.match(/^PUT \/api\/institution\/sections\/([\da-f-]{36})\/subject-teachers$/i);
      if (sectionSubjectTeacherRoute) {
        ensureSameOrigin(request);
        const session = await findSession(database, request);
        requireRole(session, "institution");
        requireFeatures(session, "schoolOperations");
        const body = await readJson(request);
        const subjectName = String(body.subject || "").trim();
        const subjectKey = subjectName.toLowerCase();
        const teacherId = body.teacherId === null || body.teacherId === ""
          ? null
          : typeof body.teacherId === "string" ? body.teacherId.trim() : "";
        if (!subjectName || subjectName.length > 100 || teacherId === "") {
          throw new HttpError(400, "Choose a timetable subject and teacher, or clear the assignment.");
        }
        const assignment = await database.transaction(async (transactionDatabase) => {
          const section = await transactionDatabase.prepare(`
            SELECT id FROM sections
            WHERE id = ? AND institution_id = ? AND archived_at IS NULL
          `).get(sectionSubjectTeacherRoute[1], session.institution_id);
          if (!section) throw new HttpError(404, "Section not found.");
          const scheduledSubject = await transactionDatabase.prepare(`
            SELECT DISTINCT TRIM(subject) AS subject
            FROM timetable_periods
            WHERE institution_id = ? AND section_id = ? AND LOWER(TRIM(subject)) = ?
          `).get(session.institution_id, section.id, subjectKey);
          if (!scheduledSubject) throw new HttpError(404, "That subject is not on this section's timetable.");
          if (!teacherId) {
            await transactionDatabase.prepare(`
              DELETE FROM section_subject_teachers
              WHERE institution_id = ? AND section_id = ? AND subject_key = ?
            `).run(session.institution_id, section.id, subjectKey);
            return null;
          }
          const teacher = await transactionDatabase.prepare(`
            SELECT id, name FROM institution_teachers WHERE id = ? AND institution_id = ?
          `).get(teacherId, session.institution_id);
          if (!teacher) throw new HttpError(404, "Teacher not found.");
          await transactionDatabase.prepare(`
            INSERT INTO section_subject_teachers
              (id, institution_id, section_id, teacher_id, subject, subject_key, assigned_at)
            VALUES (?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)
            ON CONFLICT(section_id, subject_key) DO UPDATE SET
              institution_id = excluded.institution_id,
              teacher_id = excluded.teacher_id,
              subject = excluded.subject,
              assigned_at = CURRENT_TIMESTAMP
          `).run(randomUUID(), session.institution_id, section.id, teacher.id,
            scheduledSubject.subject, subjectKey);
          return { id: teacher.id, name: teacher.name };
        });
        sendJson(response, 200, {
          sectionId: sectionSubjectTeacherRoute[1],
          subject: subjectName,
          teacher: assignment
        });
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
        for (const zone of zones) {
          zone.readerStatus = await getZoneReaderStatus(database, session.institution_id, zone.id);
        }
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
            AND sections.archived_at IS NULL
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
        const now = Date.now();
        const currentClock = currentSchoolClock(now);
        const isCurrentSchoolDate = date === currentClock.date;
        const periods = await database.prepare(`
          SELECT timetable_periods.id, timetable_periods.section_id AS sectionId,
                 sections.name AS sectionName, classes.name AS className,
                 timetable_periods.zone_id AS zoneId, campus_zones.name AS zoneName,
                 timetable_periods.subject, timetable_periods.teacher_name AS teacherName,
                 timetable_periods.starts_at AS startsAt, timetable_periods.ends_at AS endsAt
          FROM timetable_periods
          JOIN sections ON sections.id = timetable_periods.section_id
            AND sections.archived_at IS NULL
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
          const isCurrentPeriod = isCurrentSchoolDate && now >= start && now < end;
          const readerStatus = isCurrentPeriod
            ? await getZoneReaderStatus(database, session.institution_id, period.zoneId, now)
            : null;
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
              : isCurrentPeriod && readerStatus.status !== "online"
                ? "unverified"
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
            readerStatus,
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
          throw new HttpError(400, "Choose a valid class.");
        }
        const section = await database.prepare(`
          SELECT sections.id
          FROM sections
          JOIN classes ON classes.id = sections.class_id AND classes.institution_id = sections.institution_id
          WHERE classes.id = ? AND sections.id = ? AND sections.institution_id = ?
            AND sections.archived_at IS NULL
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
                 fee_payment_records.id AS paymentRecordId,
                 fee_payment_records.payment_method AS paymentMethod,
                 fee_payment_records.reference AS paymentReference,
                 fee_payment_records.note AS paymentNote,
                 fee_payment_records.received_at AS paymentReceivedAt,
                 payment_recorder.email AS recordedBy,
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
          LEFT JOIN fee_payment_records ON fee_payment_records.fee_cycle_id = fee_cycles.id
            AND fee_payment_records.institution_id = fee_cycles.institution_id
          LEFT JOIN users AS payment_recorder ON payment_recorder.id = fee_payment_records.recorded_by
          LEFT JOIN classes ON classes.id = students.class_id
          LEFT JOIN sections ON sections.id = students.section_id
            AND sections.archived_at IS NULL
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
                 sections.name AS sectionName,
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
            AND sections.archived_at IS NULL
          LEFT JOIN fee_cycles ON fee_cycles.student_id = students.id
            AND fee_cycles.institution_id = students.institution_id
            AND substr(fee_cycles.due_date, 1, 7) = ?
          WHERE students.institution_id = ? AND students.archived_at IS NULL
          GROUP BY classes.id, sections.id, classes.name
          ORDER BY classes.name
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
        const body = await readJson(request);
        const paymentMethod = body.paymentMethod === undefined
          ? "unspecified"
          : String(body.paymentMethod || "").trim().toLowerCase();
        const reference = body.reference === undefined ? "" : typeof body.reference === "string" ? body.reference.trim() : null;
        const note = body.note === undefined ? "" : typeof body.note === "string" ? body.note.trim() : null;
        if (!["cash", "upi", "bank_transfer", "cheque", "other", "unspecified"].includes(paymentMethod)) {
          throw new HttpError(400, "Choose cash, UPI, bank transfer, cheque, or other as the payment method.");
        }
        if (reference === null || reference.length > 120) throw new HttpError(400, "Payment reference must be 120 characters or fewer.");
        if (note === null || note.length > 500) throw new HttpError(400, "Payment note must be 500 characters or fewer.");
        const paidAt = Date.now();
        const paymentRecordId = randomUUID();
        await database.transaction(async (transactionDatabase) => {
          const feeCycle = await transactionDatabase.prepare(`
            SELECT id, student_id AS studentId, amount_paise AS amountPaise, status
            FROM fee_cycles WHERE id = ? AND institution_id = ?
          `).get(markPaymentRoute[1], session.institution_id);
          if (!feeCycle) throw new HttpError(404, "Fee cycle not found.");
          if (feeCycle.status === "paid") throw new HttpError(409, "This fee cycle is already marked paid.");
          const result = await transactionDatabase.prepare(`
            UPDATE fee_cycles SET status = 'paid', paid_at = ?, last_reminder_error = ''
            WHERE id = ? AND institution_id = ? AND status = 'pending'
          `).run(paidAt, feeCycle.id, session.institution_id);
          if (!result.changes) throw new HttpError(409, "This fee cycle is no longer pending.");
          await transactionDatabase.prepare(`
            INSERT INTO fee_payment_records
              (id, institution_id, student_id, fee_cycle_id, amount_paise, payment_method,
               reference, note, received_at, recorded_by)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
          `).run(paymentRecordId, session.institution_id, feeCycle.studentId, feeCycle.id,
            feeCycle.amountPaise, paymentMethod, reference, note, paidAt, session.user_id);
        });
        sendJson(response, 200, { paid: true, paidAt, paymentRecordId });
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

      if (route === "POST /api/integrations/bus-gps/locations") {
        if (!busGpsWebhookToken) throw new HttpError(503, "The bus GPS integration is not configured yet.");
        const authorization = request.headers.authorization || "";
        const providedToken = authorization.startsWith("Bearer ") ? authorization.slice(7) : "";
        if (!hasMatchingSecret(providedToken, busGpsWebhookToken)) {
          throw new HttpError(401, "Invalid integration credentials.");
        }
        const body = await readJson(request);
        const institutionId = String(body.institutionId || "").trim();
        const busId = String(body.busId || "").trim();
        const eventId = String(body.eventId || "").trim();
        const occurredAt = typeof body.occurredAt === "number" ? body.occurredAt : Date.parse(body.occurredAt);
        const latitude = parseFiniteNumberInput(body.latitude);
        const longitude = parseFiniteNumberInput(body.longitude);
        const now = Date.now();
        if (!institutionId || !busId || !eventId || eventId.length > 128 || !Number.isFinite(occurredAt)
          || occurredAt < now - 7 * 24 * 60 * 60 * 1000 || occurredAt > now + 5 * 60 * 1000
          || !Number.isFinite(latitude) || latitude < -90 || latitude > 90
          || !Number.isFinite(longitude) || longitude < -180 || longitude > 180) {
          throw new HttpError(400, "Provide valid institutionId, busId, eventId, coordinates, and a recent occurredAt timestamp.");
        }
        await requireInstitutionFeature(database, institutionId, "schoolOperations");
        const bus = await database.prepare(`
          SELECT id FROM transport_buses WHERE id = ? AND institution_id = ?
        `).get(busId, institutionId);
        if (!bus) throw new HttpError(404, "No registered bus matches that institution and bus ID.");
        let result;
        try {
          result = await database.transaction(async (transactionDatabase) => {
            const current = await transactionDatabase.prepare(`
              SELECT source_event_id AS sourceEventId, occurred_at AS occurredAt
              FROM bus_latest_locations WHERE institution_id = ? AND bus_id = ?
            `).get(institutionId, busId);
            if (current?.sourceEventId === eventId) return "duplicate";
            if (current && occurredAt <= Number(current.occurredAt)) return "out_of_order";
            await transactionDatabase.prepare(`
              INSERT INTO bus_latest_locations
                (institution_id, bus_id, source_event_id, latitude, longitude, occurred_at)
              VALUES (?, ?, ?, ?, ?, ?)
              ON CONFLICT(institution_id, bus_id) DO UPDATE SET
                source_event_id = excluded.source_event_id,
                latitude = excluded.latitude,
                longitude = excluded.longitude,
                occurred_at = excluded.occurred_at
            `).run(institutionId, busId, eventId, latitude, longitude, occurredAt);
            return "accepted";
          });
        } catch (error) {
          if (isUniqueConstraintError(error)) {
            throw new HttpError(409, "GPS event ID has already been used for another bus location.");
          }
          throw error;
        }
        if (result === "out_of_order") throw new HttpError(409, "GPS event is older than the latest accepted bus location.");
        if (result === "accepted" && getPushConfig().configured) {
          const policy = await database.prepare(`
            SELECT status FROM institution_pilot_readiness
            WHERE institution_id = ? AND gate_key = 'school-policy'
          `).get(institutionId);
          if (policy?.status === "verified") {
            const parents = await database.prepare(`
              SELECT DISTINCT parent_records.id
              FROM parent_records
              JOIN parent_transport_consents
                ON parent_transport_consents.parent_record_id = parent_records.id
                AND parent_transport_consents.institution_id = parent_records.institution_id
                AND parent_transport_consents.granted = 1
              JOIN student_transport_assignments
                ON student_transport_assignments.student_id = parent_transport_consents.student_id
                AND student_transport_assignments.institution_id = parent_records.institution_id
              JOIN students ON students.id = parent_records.student_id
                AND students.id = student_transport_assignments.student_id
                AND students.archived_at IS NULL
              WHERE parent_records.institution_id = ? AND student_transport_assignments.bus_id = ?
            `).all(institutionId, busId);
            await dispatchPush({
              institutionId,
              recipients: parents.map((parent) => ({ type: "parent", id: parent.id })),
              eventKey: `transport-location:${busId}:${Math.floor(occurredAt / (30 * 60 * 1000))}`,
              title: "School transport update",
              body: "A new school bus location update is available in CampusKavach.",
              url: "/parent-dashboard.html"
            });
          }
        }
        sendJson(response, result === "duplicate" ? 200 : 202, {
          accepted: result === "accepted",
          duplicate: result === "duplicate",
          receivedAt: now
        });
        return;
      }

      if (route === "POST /api/integrations/ble/heartbeat") {
        if (!bleGatewayToken) throw new HttpError(503, "The BLE gateway integration is not configured yet.");
        const authorization = request.headers.authorization || "";
        const providedToken = authorization.startsWith("Bearer ") ? authorization.slice(7) : "";
        if (!hasMatchingSecret(providedToken, bleGatewayToken)) throw new HttpError(401, "Invalid integration credentials.");
        const body = await readJson(request);
        const institutionId = String(body.institutionId || "").trim();
        const zoneId = String(body.zoneId || "").trim();
        const gatewayId = String(body.gatewayId || "").trim();
        if (!institutionId || !zoneId || !gatewayId || gatewayId.length > 128) {
          throw new HttpError(400, "Provide institutionId, zoneId, and a gatewayId of 128 characters or fewer.");
        }
        await requireInstitutionFeature(database, institutionId, "locationMonitoring");
        const zone = await database.prepare(`
          SELECT id FROM campus_zones
          WHERE institution_id = ? AND id = ? AND is_active = 1
        `).get(institutionId, zoneId);
        if (!zone) throw new HttpError(404, "No active zone matches that zone ID.");
        const now = Date.now();
        await database.prepare(`
          INSERT INTO zone_reader_heartbeats (id, institution_id, zone_id, gateway_id, last_seen_at)
          VALUES (?, ?, ?, ?, ?)
          ON CONFLICT(institution_id, zone_id, gateway_id)
          DO UPDATE SET last_seen_at = excluded.last_seen_at
        `).run(randomUUID(), institutionId, zone.id, gatewayId, now);
        sendJson(response, 202, { accepted: true, receivedAt: now });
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
        if (!setupEmailSender && !isSmtpConfigured()) {
          sendJson(response, 503, { error: "Password reset email is not configured. Contact your institution administrator." });
          return;
        }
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

      if (route === "POST /api/owner/request-reset") {
        ensureSameOrigin(request);
        const retryAfter = consumeRateLimit(limits, request, "owner-password-reset", 5);
        if (retryAfter) {
          sendJson(response, 429, { error: "Too many requests. Try again later." }, { "Retry-After": String(retryAfter) });
          return;
        }
        const body = await readJson(request);
        const email = normalizeEmail(body.email);
        if (!isValidEmail(email)) throw new HttpError(400, "Enter a valid email address.");
        if (!setupEmailSender && !isSmtpConfigured()) {
          sendJson(response, 503, { error: "Password reset email is not configured. Contact platform support." });
          return;
        }
        const user = await database.prepare("SELECT id, email FROM users WHERE LOWER(email) = LOWER(?) AND role = 'owner' AND institution_id IS NULL").get(email);
        if (user) {
          try {
            const setup = await createSetupToken(database, user.id);
            const setupUrl = new URL("/owner-password-reset.html", getPublicBaseUrl());
            setupUrl.searchParams.set("token", setup.token);
            await sendSetupEmail({
              to: user.email,
              institutionName: "your CampusKavach owner account",
              setupUrl: setupUrl.toString()
            });
          } catch (error) {
            await database.prepare("DELETE FROM institution_setup_tokens WHERE user_id = ? AND used_at IS NULL").run(user.id);
            console.error("Owner password reset email delivery failed:", error.message);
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

      if (route === "POST /api/auth/owner/reset") {
        ensureSameOrigin(request);
        const body = await readJson(request);
        const resetToken = typeof body.token === "string" ? body.token : "";
        if (!/^[A-Za-z0-9_-]{40,50}$/.test(resetToken)) throw new HttpError(400, "This password link is invalid or expired.");
        try {
          assertPassword(body.password);
        } catch (error) {
          throw new HttpError(400, error.message);
        }
        const passwordHash = await hashPassword(body.password);
        await database.transaction(async (transactionDatabase) => {
          const eligibleOwner = await transactionDatabase.prepare(`
            SELECT users.id
            FROM institution_setup_tokens
            JOIN users ON users.id = institution_setup_tokens.user_id
            WHERE institution_setup_tokens.token_hash = ?
              AND institution_setup_tokens.used_at IS NULL
              AND institution_setup_tokens.expires_at > ?
              AND users.role = 'owner'
              AND users.institution_id IS NULL
          `).get(hashSessionToken(resetToken), Date.now());
          if (!eligibleOwner) throw new HttpError(400, "This password link is invalid, expired, or already used.");
          const updated = await transactionDatabase.prepare(`
            UPDATE institution_setup_tokens SET used_at = CURRENT_TIMESTAMP
            WHERE token_hash = ? AND used_at IS NULL AND expires_at > ?
          `).run(hashSessionToken(resetToken), Date.now());
          if (!updated.changes) throw new HttpError(400, "This password link is invalid, expired, or already used.");
          await transactionDatabase.prepare("UPDATE users SET password_hash = ? WHERE id = ?")
            .run(passwordHash, eligibleOwner.id);
          await transactionDatabase.prepare("DELETE FROM sessions WHERE user_id = ? AND role = 'owner'")
            .run(eligibleOwner.id);
        });
        sendJson(response, 200, { reset: true });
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

      if (route === "GET /api/parent/fees/history") {
        const session = await findSession(database, request);
        requireRole(session, "parent");
        const childIds = (await getParentChildren(database, session)).map((child) => child.id);
        if (!childIds.length) {
          sendJson(response, 200, { records: [] });
          return;
        }
        const records = (await database.prepare(`
          SELECT fee_payment_records.id AS id,
                 fee_payment_records.student_id AS studentId,
                 students.name AS studentName,
                 students.student_id AS externalStudentId,
                 classes.name AS className,
                 sections.name AS sectionName,
                 fee_cycles.due_date AS dueDate,
                 fee_payment_records.amount_paise AS amountPaise,
                 fee_payment_records.payment_method AS paymentMethod,
                 fee_payment_records.reference AS reference,
                 fee_payment_records.received_at AS receivedAt
          FROM fee_payment_records
          JOIN students ON students.id = fee_payment_records.student_id
            AND students.institution_id = fee_payment_records.institution_id
          JOIN fee_cycles ON fee_cycles.id = fee_payment_records.fee_cycle_id
            AND fee_cycles.institution_id = fee_payment_records.institution_id
          LEFT JOIN classes ON classes.id = students.class_id
          LEFT JOIN sections ON sections.id = students.section_id
          WHERE fee_payment_records.institution_id = ?
            AND fee_payment_records.student_id IN (${childIds.map(() => "?").join(",")})
          ORDER BY COALESCE(fee_payment_records.received_at, 0) DESC, fee_payment_records.id DESC
          LIMIT 200
        `).all(session.institution_id, ...childIds)).map((record) => ({
          ...record,
          amount: formatRupees(record.amountPaise)
        }));
        sendJson(response, 200, { records });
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

      if (route === "GET /api/parent/classroom-presence") {
        const session = await findSession(database, request);
        requireRole(session, "parent");
        const children = await getParentChildren(database, session);
        const presence = [];
        for (const child of children) {
          const consent = await database.prepare(`
            SELECT granted FROM parent_location_consents
            WHERE parent_record_id = ? AND student_id = ?
          `).get(session.parent_record_id, child.id);
          if (consent?.granted !== 1) {
            presence.push({ studentId: child.id, studentName: child.name, consentGranted: false, status: "sharing_off" });
            continue;
          }
          const enrollment = await database.prepare(`
            SELECT section_id AS sectionId
            FROM student_enrollments
            WHERE institution_id = ? AND student_id = ? AND ended_at IS NULL
          `).get(session.institution_id, child.id);
          if (!enrollment) {
            presence.push({ studentId: child.id, studentName: child.name, consentGranted: true, status: "no_class_assignment" });
            continue;
          }
          const current = await getCurrentClassroomPresence(database, session.institution_id, enrollment.sectionId);
          const studentPresence = current.students.find((student) => student.id === child.id);
          const readerStatus = current.readerStatus?.status;
          presence.push({
            studentId: child.id,
            studentName: child.name,
            consentGranted: true,
            status: current.period
              ? readerStatus === "offline"
                ? "reader_offline"
                : readerStatus !== "online"
                  ? "reader_unknown"
                  : studentPresence?.status || "not_detected"
              : "no_scheduled_class",
            subject: current.period?.subject || null,
            roomName: current.period?.roomName || null,
            startsAt: current.period?.startsAt || null,
            endsAt: current.period?.endsAt || null,
            lastSeenAt: studentPresence?.lastSeenAt || null,
            readerLastSeenAt: current.readerStatus?.lastSeenAt || null
          });
        }
        sendJson(response, 200, { presence });
        return;
      }

      if (route === "GET /api/parent/transport") {
        const session = await findSession(database, request);
        requireRole(session, "parent");
        requireFeatures(session, "parentPortal", "schoolOperations");
        const policy = await database.prepare(`
          SELECT status FROM institution_pilot_readiness
          WHERE institution_id = ? AND gate_key = 'school-policy'
        `).get(session.institution_id);
        const schoolPolicyApproved = policy?.status === "verified";
        const children = await getParentChildren(database, session);
        const transport = [];
        for (const child of children) {
          const consent = await database.prepare(`
            SELECT granted FROM parent_transport_consents
            WHERE institution_id = ? AND parent_record_id = ? AND student_id = ?
          `).get(session.institution_id, session.parent_record_id, child.id);
          const consentGranted = consent?.granted === 1;
          const assignment = await database.prepare(`
            SELECT transport_buses.vehicle_number AS vehicleNumber,
                   transport_routes.name AS routeName,
                   transport_stops.name AS stopName,
                   transport_stops.scheduled_arrival_time AS scheduledArrivalTime,
                   bus_latest_locations.latitude,
                   bus_latest_locations.longitude,
                   bus_latest_locations.occurred_at AS occurredAt
            FROM student_transport_assignments
            JOIN transport_buses ON transport_buses.id = student_transport_assignments.bus_id
              AND transport_buses.institution_id = student_transport_assignments.institution_id
            JOIN transport_routes ON transport_routes.id = transport_buses.route_id
              AND transport_routes.institution_id = student_transport_assignments.institution_id
            JOIN transport_stops ON transport_stops.id = student_transport_assignments.stop_id
              AND transport_stops.institution_id = student_transport_assignments.institution_id
            LEFT JOIN bus_latest_locations ON bus_latest_locations.bus_id = transport_buses.id
              AND bus_latest_locations.institution_id = student_transport_assignments.institution_id
            WHERE student_transport_assignments.institution_id = ?
              AND student_transport_assignments.student_id = ?
          `).get(session.institution_id, child.id);
          if (!assignment) {
            transport.push({
              studentId: child.id,
              studentName: child.name,
              assigned: false,
              consentGranted,
              sharingAvailable: schoolPolicyApproved,
              status: "not_assigned"
            });
            continue;
          }
          if (!schoolPolicyApproved) {
            transport.push({
              studentId: child.id,
              studentName: child.name,
              assigned: true,
              consentGranted,
              sharingAvailable: false,
              status: "school_policy_unconfirmed"
            });
            continue;
          }
          if (!consentGranted) {
            transport.push({
              studentId: child.id,
              studentName: child.name,
              assigned: true,
              consentGranted: false,
              sharingAvailable: true,
              status: "sharing_off"
            });
            continue;
          }
          const now = Date.now();
          const isFresh = Number.isFinite(Number(assignment.occurredAt))
            && now - Number(assignment.occurredAt) >= 0
            && now - Number(assignment.occurredAt) <= 5 * 60 * 1000;
          transport.push({
            studentId: child.id,
            studentName: child.name,
            assigned: true,
            consentGranted: true,
            sharingAvailable: true,
            status: !assignment.occurredAt ? "waiting_for_gps" : isFresh ? "current" : "stale",
            routeName: assignment.routeName,
            vehicleNumber: assignment.vehicleNumber,
            stopName: assignment.stopName,
            scheduledArrivalTime: assignment.scheduledArrivalTime,
            location: isFresh ? {
              latitude: assignment.latitude,
              longitude: assignment.longitude,
              occurredAt: Number(assignment.occurredAt)
            } : null
          });
        }
        sendJson(response, 200, {
          schoolPolicyApproved,
          timeZone: process.env.SCHOOL_TIME_ZONE || "Asia/Kolkata",
          scheduleNotice: "Scheduled arrival times are school-day estimates, not traffic-aware ETAs.",
          transport
        });
        return;
      }

      if (route === "POST /api/parent/transport-consent") {
        ensureSameOrigin(request);
        const session = await findSession(database, request);
        requireRole(session, "parent");
        requireFeatures(session, "parentPortal", "schoolOperations");
        const body = await readJson(request);
        const studentId = String(body.studentId || "").trim();
        if (typeof body.granted !== "boolean") {
          throw new HttpError(400, "Choose whether to allow bus location sharing for this child.");
        }
        const child = (await getParentChildren(database, session)).find((candidate) => candidate.id === studentId);
        if (!child) throw new HttpError(403, "You can only manage transport sharing for a linked child.");
        if (body.granted) {
          const policy = await database.prepare(`
            SELECT status FROM institution_pilot_readiness
            WHERE institution_id = ? AND gate_key = 'school-policy'
          `).get(session.institution_id);
          if (policy?.status !== "verified") {
            throw new HttpError(409, "The school must confirm its transport privacy policy before sharing can be enabled.");
          }
          const assignment = await database.prepare(`
            SELECT student_id FROM student_transport_assignments
            WHERE institution_id = ? AND student_id = ?
          `).get(session.institution_id, child.id);
          if (!assignment) throw new HttpError(409, "The school has not assigned this child to a bus and stop yet.");
        }
        await database.prepare(`
          INSERT INTO parent_transport_consents
            (institution_id, parent_record_id, student_id, granted, updated_at)
          VALUES (?, ?, ?, ?, ?)
          ON CONFLICT (parent_record_id, student_id)
          DO UPDATE SET granted = excluded.granted, updated_at = excluded.updated_at
        `).run(session.institution_id, session.parent_record_id, child.id, body.granted ? 1 : 0, Date.now());
        sendJson(response, 200, { studentId: child.id, granted: body.granted });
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

      if (request.method === "GET" && ["/institution-dashboard.html", "/institution-students.html", "/institution-admissions.html", "/institution-school.html", "/institution-transport.html", "/institution-payments.html", "/institution-rooms.html", "/institution-permissions.html", "/student-detail.html"].includes(url.pathname)) {
        const session = await findSession(database, request);
        if (!session || session.role !== "institution") {
          response.writeHead(302, {
            Location: "/institution-login.html",
            "Cache-Control": "no-store"
          });
          response.end();
          return;
        }
        if (url.pathname === "/institution-transport.html" && !session.features.schoolOperations) {
          response.writeHead(302, { Location: "/institution-dashboard.html", "Cache-Control": "no-store" });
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

      if (request.method === "GET" && url.pathname === "/teacher-portal.html") {
        const session = await findTeacherSession(database, request);
        if (!session || !session.features?.schoolOperations) {
          response.writeHead(302, { Location: "/teacher-login.html", "Cache-Control": "no-store" });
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
    const [reminders, feePushReminders, retention] = await Promise.all([
      processFeeReminders(database),
      processFeePushReminders(database, Date.now(), dispatchPush, getPushConfig()),
      pruneExpiredLocationEvents(database)
    ]);
    return {
      ...reminders,
      pushRemindersSent: feePushReminders.sent,
      pushRemindersFailed: feePushReminders.failed,
      locationEventsDeleted: retention.deletedEvents
    };
  };
  server.closeDatabase = async () => {
    if (attendanceAlertTimer) clearInterval(attendanceAlertTimer);
    if (locationRetentionTimer) clearInterval(locationRetentionTimer);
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
