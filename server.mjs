import { createServer } from "node:http";
import { randomBytes, randomUUID, timingSafeEqual } from "node:crypto";
import { readFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createApplicationDatabase } from "./lib/application-database.mjs";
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
          institutions.is_active AS institution_is_active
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
  return session;
}

function requireRole(session, role) {
  if (!session || session.role !== role) throw new HttpError(401, "Sign in to continue.");
}

export async function processAttendanceAlerts(database, now = Date.now()) {
  const outsideStudents = await database.prepare(`
    SELECT id, institution_id, outside_since
    FROM students
    WHERE status = 'Outside' AND outside_since IS NOT NULL
  `).all();
  const createAlert = database.prepare(`
    INSERT OR IGNORE INTO attendance_alerts
      (id, institution_id, student_id, episode_started_at, alert_type, delivery_status, created_at)
    VALUES (?, ?, ?, ?, ?, ?, ?)
  `);

  for (const student of outsideStudents) {
    const outsideDuration = now - student.outside_since;
    if (outsideDuration >= 2 * 60 * 60 * 1000) {
      await createAlert.run(randomUUID(), student.institution_id, student.id, student.outside_since, "warden_2h", "not_applicable", now);
    }
    if (outsideDuration >= 4 * 60 * 60 * 1000) {
      await createAlert.run(randomUUID(), student.institution_id, student.id, student.outside_since, "parent_4h", "pending", now);
    }
  }
}

function normalizeStudentRow(student) {
  return {
    id: student.id,
    studentId: student.student_id,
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
    outsideSince: student.outside_since
  };
}

async function getAvailableHostelRooms(database, institutionId, excludedStudentId = null) {
  const institution = await database.prepare("SELECT institution_type, layout_config FROM institutions WHERE id = ?").get(institutionId);
  if (!institution || institution.institution_type !== "hostel") return { type: institution?.institution_type || null, rooms: [] };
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
        WHERE institution_id = ? AND (room = ? OR room = ?) ${occupancyFilter}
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
  const institution = await database.prepare("SELECT institution_type, layout_config FROM institutions WHERE id = ?").get(institutionId);
  if (!institution) return { type: null, floors: [], summary: { floors: 0, rooms: 0, beds: 0, occupied: 0, available: 0 } };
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
        WHERE institution_id = ? AND (room = ? OR room = ?)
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
    FROM students WHERE TRIM(parent_phone) != '' AND parent_contact_fingerprint IS NULL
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
        WHERE institution_id = ? AND parent_contact_fingerprint = ?
        ORDER BY LOWER(name)
      `).all(session.institution_id, verifiedChild.parent_contact_fingerprint)
    : database.prepare(`
        SELECT id, name, student_id AS studentId, room, status, outside_since AS outsideSince
        FROM students WHERE id = ? AND institution_id = ?
      `).all(verifiedChild.student_id, session.institution_id));
  return students;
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
      sendJson(response, 403, { error: "Use your institution setup link to create your password first." });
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
  runBackgroundJobs = true
} = {}) {
  const database = providedDatabase || createApplicationDatabase(databasePath);
  const recordKey = providedRecordKey || loadRecordKey();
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
          institutionName: session.institution_name || null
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
                 institutions.is_active, institutions.created_at, users.email AS admin_email,
                 users.email_verified
          FROM institutions
          LEFT JOIN users ON users.institution_id = institutions.id AND users.role = 'institution'
          ORDER BY institutions.created_at DESC, LOWER(institutions.name)
        `).all();
        sendJson(response, 200, {
          ownerEmail: session.email || null,
          counts,
          institutions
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

      if (route === "GET /api/institution/students") {
        const session = await findSession(database, request);
        requireRole(session, "institution");
        const students = await database.prepare(`
             SELECT id, student_id, name, room, bed_number, joining_date, monthly_fee_paise,
               parent_name, parent_phone, reminder_consent, fee, status, outside_since
          FROM students WHERE institution_id = ?
          ORDER BY LOWER(name)
        `).all(session.institution_id);
        sendJson(response, 200, { students: students.map(normalizeStudentRow) });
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
          await database.prepare(`
            INSERT INTO students
              (id, institution_id, student_id, name, room, bed_number, joining_date, monthly_fee_paise,
               parent_name, parent_phone, reminder_consent, fee, status, outside_since)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
          `).run(
            id,
            session.institution_id,
            studentId,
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
          await linkGuardianToStudent(database, {
            institutionId: session.institution_id,
            studentId: id,
            name,
            externalStudentId: studentId,
            parentPhone
          }, recordKey);
        } catch (error) {
          if (isUniqueConstraintError(error)) throw new HttpError(409, "That student ID is already registered.");
          throw error;
        }
        const student = await database.prepare(`
          SELECT id, student_id, name, room, bed_number, joining_date, monthly_fee_paise,
                 parent_name, parent_phone, reminder_consent, fee, status, outside_since
          FROM students WHERE id = ? AND institution_id = ?
        `).get(id, session.institution_id);
        sendJson(response, 201, { student: normalizeStudentRow(student) });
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
        const room = String(body.room || "").trim();
        const currentStudent = await database.prepare("SELECT room, bed_number, parent_phone FROM students WHERE id = ? AND institution_id = ?")
          .get(studentUpdateRoute[1], session.institution_id);
        if (!currentStudent) throw new HttpError(404, "Student not found.");
        if (room !== currentStudent.room) await assertRoomAvailable(database, session.institution_id, room, studentUpdateRoute[1]);
        const bedNumber = Object.hasOwn(body, "bedNumber")
          ? body.bedNumber === null || body.bedNumber === "" ? null : Number(body.bedNumber)
          : room === currentStudent.room ? currentStudent.bed_number : null;
        await assertBedAvailable(database, session.institution_id, room, bedNumber, studentUpdateRoute[1]);
        try {
          const result = await database.prepare(`
            UPDATE students
            SET student_id = ?, name = ?, room = ?, bed_number = ?, updated_at = CURRENT_TIMESTAMP
            WHERE id = ? AND institution_id = ?
          `).run(
            studentId,
            name,
            room,
            bedNumber,
            studentUpdateRoute[1],
            session.institution_id
          );
          if (!result.changes) throw new HttpError(404, "Student not found.");
          await linkGuardianToStudent(database, {
            institutionId: session.institution_id,
            studentId: studentUpdateRoute[1],
            name,
            externalStudentId: studentId,
            parentPhone: currentStudent.parent_phone
          }, recordKey);
        } catch (error) {
          if (isUniqueConstraintError(error)) throw new HttpError(409, "That student ID is already registered.");
          throw error;
        }
        const student = await database.prepare(`
          SELECT id, student_id, name, room, bed_number, parent_name, parent_phone, reminder_consent, fee, status, outside_since
          FROM students WHERE id = ? AND institution_id = ?
        `).get(studentUpdateRoute[1], session.institution_id);
        sendJson(response, 200, { student: normalizeStudentRow(student) });
        return;
      }

      if (route === "GET /api/institution/payments") {
        const session = await findSession(database, request);
        requireRole(session, "institution");
        await createDueFeeCycles(database);
        const payments = (await database.prepare(`
          SELECT fee_cycles.id, fee_cycles.due_date AS dueDate,
                 fee_cycles.amount_paise AS amountPaise, fee_cycles.status,
                 fee_cycles.paid_at AS paidAt, fee_cycles.reminders_sent AS remindersSent,
                 fee_cycles.last_reminder_error AS reminderError,
                 students.name AS studentName, students.student_id AS studentId,
                 students.parent_name AS parentName
          FROM fee_cycles
          JOIN students ON students.id = fee_cycles.student_id
          WHERE fee_cycles.institution_id = ?
          ORDER BY CASE fee_cycles.status WHEN 'pending' THEN 0 ELSE 1 END,
                   fee_cycles.due_date DESC, LOWER(students.name)
          LIMIT 500
        `).all(session.institution_id)).map((payment) => ({
          ...payment,
          amount: formatRupees(payment.amountPaise),
          paid: payment.status === "paid"
        }));
        sendJson(response, 200, {
          currentMonth: dateInTimeZone().slice(0, 7),
          today: dateInTimeZone(),
          whatsappConfigured: getWhatsAppFeeConfig().configured,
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
        const result = await database.prepare("DELETE FROM students WHERE id = ? AND institution_id = ?")
          .run(studentDeleteRoute[1], session.institution_id);
        if (!result.changes) throw new HttpError(404, "Student not found.");
        sendJson(response, 200, { deleted: true });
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
        sendJson(response, 200, { alerts });
        return;
      }

      const acknowledgeAlertRoute = route.match(/^POST \/api\/institution\/attendance\/alerts\/([\da-f-]{36})\/acknowledge$/i);
      if (acknowledgeAlertRoute) {
        ensureSameOrigin(request);
        const session = await findSession(database, request);
        requireRole(session, "institution");
        const result = await database.prepare(`
          UPDATE attendance_alerts SET acknowledged_at = ?
          WHERE id = ? AND institution_id = ? AND alert_type = 'warden_2h'
        `).run(Date.now(), acknowledgeAlertRoute[1], session.institution_id);
        if (!result.changes) throw new HttpError(404, "Warden alert not found.");
        sendJson(response, 200, { acknowledged: true });
        return;
      }

      if (route === "POST /api/integrations/essl/events") {
        if (!esslWebhookToken) throw new HttpError(503, "The ESSL integration is not configured yet.");
        const authorization = request.headers.authorization || "";
        const providedToken = authorization.startsWith("Bearer ") ? authorization.slice(7) : "";
        if (!hasMatchingSecret(providedToken, esslWebhookToken)) throw new HttpError(401, "Invalid integration credentials.");
        const body = await readJson(request);
        const institutionId = String(body.institutionId || "").trim();
        const studentId = String(body.studentId || "").trim();
        const sourceEventId = String(body.eventId || "").trim();
        const eventType = String(body.event || "").trim().toUpperCase();
        const occurredAt = typeof body.occurredAt === "number" ? body.occurredAt : Date.parse(body.occurredAt);
        if (!institutionId || !studentId || !sourceEventId || !["IN", "OUT"].includes(eventType) || !Number.isFinite(occurredAt)) {
          throw new HttpError(400, "Provide institutionId, studentId, eventId, event (IN or OUT), and a valid occurredAt timestamp.");
        }
        if (occurredAt > Date.now() + 5 * 60 * 1000) throw new HttpError(400, "Attendance timestamps cannot be in the future.");
        const student = await database.prepare("SELECT id, status, outside_since FROM students WHERE institution_id = ? AND student_id = ?")
          .get(institutionId, studentId);
        if (!student) throw new HttpError(404, "No registered student matches that ESSL student ID.");
        const eventRecordId = randomUUID();
        try {
          await database.prepare(`
            INSERT INTO attendance_events (id, institution_id, student_id, source_event_id, event_type, occurred_at)
            VALUES (?, ?, ?, ?, ?, ?)
          `).run(eventRecordId, institutionId, student.id, sourceEventId, eventType, occurredAt);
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
        const body = await readJson(request);
        const email = normalizeEmail(body.email);
        if (!isValidEmail(email)) throw new HttpError(400, "Enter a valid email address.");
        const user = await database.prepare("SELECT id, institution_id, email FROM users WHERE LOWER(email) = LOWER(?) AND role = 'institution'").get(email);
        if (!user) {
          sendJson(response, 200, { resetRequested: true, email });
          return;
        }
        const baseUrl = getPublicBaseUrl();
        const setup = await createSetupToken(database, user.id);
        const setupUrl = new URL("/institution-setup.html", baseUrl);
        setupUrl.searchParams.set("token", setup.token);
        sendJson(response, 200, {
          resetRequested: true,
          email: user.email,
          setupUrl: setupUrl.toString(),
          expiresAt: setup.expiresAt,
          emailDelivery: "manual"
        });
        return;
      }

      if (route === "POST /api/owner/institutions/register") {
        ensureSameOrigin(request);
        const session = await findSession(database, request);
        requireRole(session, "owner");
        const body = await readJson(request);
        const name = typeof body.name === "string" ? body.name.trim() : "";
        const email = normalizeEmail(body.email);
        if (name.length < 2 || name.length > 120) throw new HttpError(400, "Institution name must be between 2 and 120 characters.");
        if (!isValidEmail(email)) throw new HttpError(400, "Enter a valid institution admin email.");

        const institutionType = normalizeInstitutionType(body.type ?? "hostel");
        const institutionId = randomUUID();
        const userId = randomUUID();
        const temporaryPasswordHash = await hashPassword(randomBytes(32).toString("base64url"));

        let setup;
        try {
          setup = await database.transaction(async (transactionDatabase) => {
            await transactionDatabase.prepare("INSERT INTO institutions (id, name, institution_type, layout_config, is_active) VALUES (?, ?, ?, '{}', 1)")
              .run(institutionId, name, institutionType);
            await transactionDatabase.prepare(`
              INSERT INTO users (id, email, password_hash, role, institution_id, email_verified)
              VALUES (?, ?, ?, 'institution', ?, 0)
            `).run(userId, email, temporaryPasswordHash, institutionId);
            return createSetupToken(transactionDatabase, userId);
          });
        } catch (error) {
          if (error.code === "ERR_SQLITE_CONSTRAINT_UNIQUE") {
            throw new HttpError(409, "An account with that email already exists.");
          }
          throw error;
        }
        const baseUrl = getPublicBaseUrl();
        const setupUrl = new URL("/institution-setup.html", baseUrl);
        setupUrl.searchParams.set("token", setup.token);
        sendJson(response, 201, {
          institution: { id: institutionId, name, type: institutionType, isActive: true, adminEmail: email },
          setupUrl: setupUrl.toString(),
          setupExpiresAt: setup.expiresAt,
          emailDelivery: "manual"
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
        const setup = await createSetupToken(database, user.id);
        const baseUrl = getPublicBaseUrl();
        const setupUrl = new URL("/institution-setup.html", baseUrl);
        setupUrl.searchParams.set("token", setup.token);
        sendJson(response, 200, {
          institutionId,
          email: user.email,
          setupUrl: setupUrl.toString(),
          expiresAt: setup.expiresAt,
          emailDelivery: "manual"
        });
        return;
      }

      if (route === "POST /api/auth/institution/activate") {
        ensureSameOrigin(request);
        const body = await readJson(request);
        const setupToken = typeof body.token === "string" ? body.token : "";
        if (!/^[A-Za-z0-9_-]{40,50}$/.test(setupToken)) throw new HttpError(400, "This setup link is invalid or expired.");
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
            if (!user) throw new HttpError(400, "This setup link is invalid, expired, or already used.");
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
          WHERE institution_id = ? AND LOWER(student_id) = LOWER(?)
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
          SELECT parent_records.id, parent_records.institution_id, institutions.name AS institution_name
          FROM parent_records
          JOIN institutions ON institutions.id = parent_records.institution_id
          WHERE parent_records.match_fingerprint = ?
        `).get(matchFingerprint);
        if (!record) {
          sendJson(response, 401, { error: "We could not verify those details. Check them or contact your institution." });
          return;
        }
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
        sendJson(response, 200, { institutionName: session.institution_name, children: await getParentChildren(database, session) });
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

      if (request.method === "GET" && ["/institution-dashboard.html", "/institution-students.html", "/institution-payments.html", "/institution-rooms.html", "/institution-permissions.html", "/student-detail.html"].includes(url.pathname)) {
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
          "Cache-Control": "no-cache"
        });
        response.end(page);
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
