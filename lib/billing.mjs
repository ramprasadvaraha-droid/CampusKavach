import { randomUUID } from "node:crypto";
import { parseInstitutionFeatures } from "./features.mjs";

const REMINDER_INTERVAL_MS = 48 * 60 * 60 * 1000;

export function dateInTimeZone(timestamp = Date.now(), timeZone = process.env.BILLING_TIME_ZONE || "Asia/Kolkata") {
  const parts = new Intl.DateTimeFormat("en", {
    timeZone,
    year: "numeric",
    month: "2-digit",
    day: "2-digit"
  }).formatToParts(new Date(timestamp));
  const values = Object.fromEntries(parts.map((part) => [part.type, part.value]));
  return `${values.year}-${values.month}-${values.day}`;
}

export function addMonthsClamped(dateValue, monthOffset) {
  const match = String(dateValue).match(/^(\d{4})-(\d{2})-(\d{2})$/);
  if (!match || !Number.isInteger(monthOffset)) throw new TypeError("Use an ISO date and an integer month offset.");
  const year = Number(match[1]);
  const month = Number(match[2]);
  const day = Number(match[3]);
  const parsedDate = new Date(Date.UTC(year, month - 1, day));
  if (parsedDate.getUTCFullYear() !== year || parsedDate.getUTCMonth() !== month - 1 || parsedDate.getUTCDate() !== day) {
    throw new TypeError("The ISO date is invalid.");
  }
  const firstOfMonth = new Date(Date.UTC(year, month - 1 + monthOffset, 1));
  const targetYear = firstOfMonth.getUTCFullYear();
  const targetMonth = firstOfMonth.getUTCMonth();
  const lastDay = new Date(Date.UTC(targetYear, targetMonth + 1, 0)).getUTCDate();
  const targetDay = Math.min(day, lastDay);
  return `${targetYear}-${String(targetMonth + 1).padStart(2, "0")}-${String(targetDay).padStart(2, "0")}`;
}

export function formatRupees(amountPaise) {
  return new Intl.NumberFormat("en-IN", {
    style: "currency",
    currency: "INR",
    minimumFractionDigits: 2
  }).format(amountPaise / 100);
}

export function parseMonthlyFeePaise(value) {
  const amountText = String(value ?? "0").trim().replace(/[₹,\s]/g, "");
  if (!/^\d+(?:\.\d{1,2})?$/.test(amountText)) throw new TypeError("Enter a valid monthly fee amount.");
  const [rupees, paise = ""] = amountText.split(".");
  const amountPaise = Number(rupees) * 100 + Number(paise.padEnd(2, "0"));
  if (!Number.isSafeInteger(amountPaise)) throw new TypeError("Monthly fee amount is too large.");
  return amountPaise;
}

export function validateJoiningDate(value, now = Date.now(), timeZone = process.env.BILLING_TIME_ZONE || "Asia/Kolkata") {
  const joiningDate = String(value || dateInTimeZone(now, timeZone));
  addMonthsClamped(joiningDate, 0);
  if (joiningDate > dateInTimeZone(now, timeZone)) throw new TypeError("Joining date cannot be in the future.");
  return joiningDate;
}

export function getWhatsAppFeeConfig(environment = process.env) {
  const config = {
    accessToken: String(environment.WHATSAPP_ACCESS_TOKEN || "").trim(),
    phoneNumberId: String(environment.WHATSAPP_PHONE_NUMBER_ID || "").trim(),
    templateName: String(environment.WHATSAPP_FEE_TEMPLATE_NAME || "").trim(),
    templateLanguage: String(environment.WHATSAPP_FEE_TEMPLATE_LANGUAGE || "en_US").trim(),
    apiVersion: String(environment.WHATSAPP_GRAPH_API_VERSION || "v23.0").trim()
  };
  config.configured = Boolean(
    config.accessToken && config.phoneNumberId && config.templateName
      && /^v\d+\.\d+$/.test(config.apiVersion)
  );
  return config;
}

export async function createDueFeeCycles(database, now = Date.now(), timeZone = process.env.BILLING_TIME_ZONE || "Asia/Kolkata") {
  const today = dateInTimeZone(now, timeZone);
  await database.prepare("DELETE FROM fee_cycles WHERE status = 'pending' AND due_date > ?").run(today);
  const students = await database.prepare(`
    SELECT students.id, students.institution_id, students.joining_date, students.monthly_fee_paise,
           institutions.features_json
    FROM students
    JOIN institutions ON institutions.id = students.institution_id
    WHERE students.archived_at IS NULL AND students.monthly_fee_paise > 0
      AND students.joining_date IS NOT NULL AND students.joining_date <= ?
  `).all(today);
  const createCycle = database.prepare(`
    INSERT OR IGNORE INTO fee_cycles (id, institution_id, student_id, due_date, amount_paise, created_at)
    VALUES (?, ?, ?, ?, ?, ?)
  `);
  let cyclesCreated = 0;

  for (const student of students) {
    if (!parseInstitutionFeatures(student.features_json).feeManagement) continue;
    const [joiningYear, joiningMonth] = student.joining_date.split("-").map(Number);
    const [todayYear, todayMonth] = today.split("-").map(Number);
    const firstCurrentMonthOffset = Math.max(1, (todayYear - joiningYear) * 12 + todayMonth - joiningMonth);
    for (let monthOffset = firstCurrentMonthOffset; monthOffset <= firstCurrentMonthOffset; monthOffset += 1) {
      const dueDate = addMonthsClamped(student.joining_date, monthOffset);
      if (dueDate > today) break;
      const result = await createCycle.run(randomUUID(), student.institution_id, student.id, dueDate, student.monthly_fee_paise, now);
      cyclesCreated += result.changes;
    }
  }
  return { cyclesCreated };
}

async function sendFeeReminder(candidate, config, fetcher) {
  const recipient = String(candidate.parent_phone || "").replace(/\D/g, "");
  if (!/^\d{8,15}$/.test(recipient)) throw new Error("The guardian WhatsApp number is invalid.");
  const response = await fetcher(`https://graph.facebook.com/${config.apiVersion}/${config.phoneNumberId}/messages`, {
    method: "POST",
    headers: {
      Authorization: `Bearer ${config.accessToken}`,
      "Content-Type": "application/json"
    },
    signal: AbortSignal.timeout(15_000),
    body: JSON.stringify({
      messaging_product: "whatsapp",
      to: recipient,
      type: "template",
      template: {
        name: config.templateName,
        language: { code: config.templateLanguage },
        components: [{
          type: "body",
          parameters: [candidate.parent_name || "Guardian", candidate.student_name, candidate.due_date, formatRupees(candidate.amount_paise)]
            .map((text) => ({ type: "text", text: String(text) }))
        }]
      }
    })
  });
  const result = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(result.error?.message || `WhatsApp request failed (${response.status}).`);
}

export async function processFeeReminders(database, {
  now = Date.now(),
  timeZone = process.env.BILLING_TIME_ZONE || "Asia/Kolkata",
  environment = process.env,
  fetcher = globalThis.fetch
} = {}) {
  const { cyclesCreated } = await createDueFeeCycles(database, now, timeZone);
  const config = getWhatsAppFeeConfig(environment);
  if (!config.configured) return { configured: false, cyclesCreated, remindersSent: 0, remindersFailed: 0 };

  const today = dateInTimeZone(now, timeZone);
  const candidates = await database.prepare(`
    SELECT fee_cycles.id, fee_cycles.due_date, fee_cycles.amount_paise,
           fee_cycles.last_reminder_attempt_at, students.name AS student_name,
           students.parent_name, students.parent_phone, institutions.features_json
    FROM fee_cycles
    JOIN students ON students.id = fee_cycles.student_id
    JOIN institutions ON institutions.id = fee_cycles.institution_id
    WHERE fee_cycles.status = 'pending'
      AND fee_cycles.due_date <= ?
      AND students.archived_at IS NULL
      AND students.reminder_consent = 1
      AND TRIM(students.parent_phone) != ''
      AND (fee_cycles.last_reminder_attempt_at IS NULL OR fee_cycles.last_reminder_attempt_at <= ?)
    ORDER BY fee_cycles.due_date, students.name COLLATE NOCASE
  `).all(today, now - REMINDER_INTERVAL_MS);
  const claimReminder = database.prepare(`
    UPDATE fee_cycles SET last_reminder_attempt_at = ?, last_reminder_error = ''
    WHERE id = ? AND status = 'pending'
      AND (last_reminder_attempt_at IS NULL OR last_reminder_attempt_at <= ?)
  `);
  const markSent = database.prepare(`
    UPDATE fee_cycles SET reminders_sent = reminders_sent + 1, last_reminder_error = ''
    WHERE id = ? AND status = 'pending'
  `);
  const markFailed = database.prepare(`
    UPDATE fee_cycles SET last_reminder_error = ?
    WHERE id = ? AND status = 'pending'
  `);
  let remindersSent = 0;
  let remindersFailed = 0;

  for (const candidate of candidates.filter((row) => parseInstitutionFeatures(row.features_json).feeManagement)) {
    if (!(await claimReminder.run(now, candidate.id, now - REMINDER_INTERVAL_MS)).changes) continue;
    try {
      await sendFeeReminder(candidate, config, fetcher);
      await markSent.run(candidate.id);
      remindersSent += 1;
    } catch (error) {
      await markFailed.run(String(error.message || "WhatsApp delivery failed.").slice(0, 500), candidate.id);
      remindersFailed += 1;
    }
  }

  return { configured: true, cyclesCreated, remindersSent, remindersFailed };
}