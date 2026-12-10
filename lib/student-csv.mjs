const MAX_CSV_CHARACTERS = 2 * 1024 * 1024;
const MAX_STUDENT_ROWS = 200;
const CSV_COLUMNS = new Map([
  ["studentid", "studentId"],
  ["name", "name"],
  ["parentname", "parentName"],
  ["parentphone", "parentPhone"],
  ["joiningdate", "joiningDate"],
  ["monthlyfee", "monthlyFee"],
  ["bletagid", "bleTagId"]
]);

export function parseCsvRows(text) {
  const rows = [];
  let row = [];
  let value = "";
  let quoted = false;
  let closedQuote = false;
  const source = text.replace(/^\uFEFF/, "");

  for (let index = 0; index < source.length; index += 1) {
    const character = source[index];
    if (quoted) {
      if (character === '"') {
        if (source[index + 1] === '"') {
          value += '"';
          index += 1;
        } else {
          quoted = false;
          closedQuote = true;
        }
      } else {
        value += character;
      }
      continue;
    }

    if (closedQuote && character !== "," && character !== "\r" && character !== "\n") {
      throw new TypeError("Remove characters after a closing quote in the CSV file.");
    }
    if (character === '"') {
      if (value) throw new TypeError("Quote fields that contain commas or line breaks.");
      quoted = true;
    } else if (character === ",") {
      row.push(value);
      value = "";
      closedQuote = false;
    } else if (character === "\r" || character === "\n") {
      if (character === "\r" && source[index + 1] === "\n") index += 1;
      row.push(value);
      rows.push(row);
      row = [];
      value = "";
      closedQuote = false;
    } else {
      value += character;
    }
  }

  if (quoted) throw new TypeError("The CSV file has an unclosed quoted field.");
  if (value || row.length) {
    row.push(value);
    rows.push(row);
  }
  return rows.filter((cells) => cells.some((cell) => cell.trim()));
}

function normalizeHeader(value) {
  return String(value || "").trim().toLowerCase().replace(/[\s_-]/g, "");
}

function currentLocalDate() {
  const parts = new Intl.DateTimeFormat("en", {
    timeZone: "Asia/Kolkata",
    year: "numeric",
    month: "2-digit",
    day: "2-digit"
  }).formatToParts(new Date());
  const values = Object.fromEntries(parts.map((part) => [part.type, part.value]));
  return `${values.year}-${values.month}-${values.day}`;
}

function parseFee(value) {
  const normalized = String(value || "").trim().replace(/[₹,\s]/g, "");
  const amount = normalized || "0";
  if (!/^\d+(?:\.\d{1,2})?$/.test(amount)) return { value: amount, paise: null };
  const [rupees, fraction = ""] = amount.split(".");
  const paise = Number(rupees) * 100 + Number(fraction.padEnd(2, "0"));
  if (!Number.isSafeInteger(paise)) return { value: amount, paise: null };
  return { value: `${rupees}.${fraction.padEnd(2, "0")}`, paise };
}

export function prepareStudentCsvImport(text, {
  features,
  existingStudents = [],
  classes = [],
  selectedClassId = "",
  selectedSectionId = "",
  today = currentLocalDate()
} = {}) {
  if (typeof text !== "string" || !text.trim()) throw new TypeError("Choose a non-empty CSV file.");
  if (text.length > MAX_CSV_CHARACTERS) throw new TypeError("CSV files must be 2 MB or smaller.");

  const [headerRow, ...dataRows] = parseCsvRows(text);
  if (!headerRow?.length) throw new TypeError("The CSV file must include a header row.");
  if (dataRows.length > MAX_STUDENT_ROWS) {
    throw new TypeError(`Import up to ${MAX_STUDENT_ROWS} students at a time.`);
  }

  const headers = headerRow.map((header) => {
    const normalized = normalizeHeader(header);
    const column = CSV_COLUMNS.get(normalized);
    if (!column) throw new TypeError(`Unknown CSV column "${header.trim()}". Use the provided template headers.`);
    return column;
  });
  if (new Set(headers).size !== headers.length) throw new TypeError("The CSV file contains duplicate column headers.");
  for (const requiredColumn of ["studentId", "name", "joiningDate"]) {
    if (!headers.includes(requiredColumn)) throw new TypeError(`The CSV file must include a "${requiredColumn}" column.`);
  }

  let targetClassId = null;
  let targetSectionId = null;
  if (features?.schoolOperations) {
    const selectedClass = classes.find((schoolClass) => schoolClass.id === selectedClassId);
    const selectedSection = selectedClass?.sections.find((section) => section.id === selectedSectionId);
    if (!selectedClass || !selectedSection) {
      throw new TypeError("Select a class and section before importing students.");
    }
    targetClassId = selectedClass.id;
    targetSectionId = selectedSection.id;
  }

  const rows = dataRows.map((cells, index) => {
    const errors = [];
    if (cells.slice(headers.length).some((cell) => cell.trim())) {
      errors.push("This row has more values than the header.");
    }
    const values = Object.fromEntries(headers.map((header, cellIndex) => [header, String(cells[cellIndex] || "").trim()]));
    const studentId = values.studentId || "";
    const name = values.name || "";
    const joiningDate = values.joiningDate || "";
    const parentName = values.parentName || "";
    const parentPhone = values.parentPhone || "";
    const fee = parseFee(values.monthlyFee);
    const bleTagId = values.bleTagId || "";

    if (!studentId) errors.push("Student ID is required.");
    if (!name) errors.push("Student name is required.");
    if (parentPhone && !/^\d{7,15}$/.test(parentPhone.replace(/\D/g, ""))) {
      errors.push("Parent mobile must contain 7 to 15 digits.");
    }
    if (!/^\d{4}-\d{2}-\d{2}$/.test(joiningDate)
      || Number.isNaN(Date.parse(`${joiningDate}T00:00:00Z`))
      || new Date(`${joiningDate}T00:00:00Z`).toISOString().slice(0, 10) !== joiningDate) {
      errors.push("Joining date must be a valid YYYY-MM-DD date.");
    } else if (joiningDate > today) {
      errors.push("Joining date cannot be in the future.");
    }
    if (fee.paise === null) errors.push("Monthly fee must be a non-negative amount with up to 2 decimals.");
    if (!features?.feeManagement && fee.paise > 0) errors.push("Fee management is not enabled; use a zero monthly fee.");
    if (bleTagId.length > 128) errors.push("BLE tag ID must be 128 characters or fewer.");
    if (!features?.locationMonitoring && bleTagId) {
      errors.push("Location monitoring is not enabled; remove the BLE tag ID.");
    }

    return {
      rowNumber: index + 2,
      student: {
        studentId,
        name,
        parentName,
        parentPhone,
        joiningDate,
        monthlyFee: features?.feeManagement && fee.paise !== null ? fee.value : "0",
        bleTagId: features?.locationMonitoring ? bleTagId : "",
        classId: targetClassId,
        sectionId: targetSectionId
      },
      errors,
      status: errors.length ? "blocked" : "ready"
    };
  });

  const studentIdCounts = new Map();
  const bleTagCounts = new Map();
  for (const row of rows) {
    const studentId = row.student.studentId.toLowerCase();
    if (studentId) studentIdCounts.set(studentId, (studentIdCounts.get(studentId) || 0) + 1);
    const bleTagId = row.student.bleTagId.toLowerCase();
    if (bleTagId) bleTagCounts.set(bleTagId, (bleTagCounts.get(bleTagId) || 0) + 1);
  }

  const existingStudentIds = new Set(existingStudents.map((student) => String(student.studentId || "").toLowerCase()));
  const existingBleTags = new Set(existingStudents
    .filter((student) => !student.archivedAt)
    .map((student) => String(student.bleTagId || "").toLowerCase())
    .filter(Boolean));
  for (const row of rows) {
    const studentId = row.student.studentId.toLowerCase();
    const bleTagId = row.student.bleTagId.toLowerCase();
    if (studentId && studentIdCounts.get(studentId) > 1) row.errors.push("Student ID is duplicated in this file.");
    else if (studentId && existingStudentIds.has(studentId)) row.errors.push("Student ID is already registered.");
    if (bleTagId && bleTagCounts.get(bleTagId) > 1) row.errors.push("BLE tag ID is duplicated in this file.");
    else if (bleTagId && existingBleTags.has(bleTagId)) row.errors.push("BLE tag ID is already assigned.");
    if (row.errors.length) row.status = "blocked";
  }

  if (!rows.length) throw new TypeError("The CSV file has no student rows.");
  return { rows, targetClassId, targetSectionId };
}
