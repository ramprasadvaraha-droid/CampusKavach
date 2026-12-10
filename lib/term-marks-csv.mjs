import { parseCsvRows } from "./student-csv.mjs";

const MAX_CSV_CHARACTERS = 2 * 1024 * 1024;
const MAX_STUDENT_ROWS = 500;
const CSV_COLUMNS = new Map([
  ["studentid", "studentId"],
  ["name", "name"],
  ["score", "score"],
  ["status", "status"],
  ["remark", "remark"]
]);

function normalizeHeader(value) {
  return String(value || "").trim().toLowerCase().replace(/[\s_-]/g, "");
}

export function prepareTermMarksCsvImport(text, { students = [], maximumScore } = {}) {
  if (typeof text !== "string" || !text.trim()) throw new TypeError("Choose a non-empty CSV file.");
  if (text.length > MAX_CSV_CHARACTERS) throw new TypeError("CSV files must be 2 MB or smaller.");
  if (!Number.isFinite(Number(maximumScore)) || Number(maximumScore) <= 0) {
    throw new TypeError("Choose a subject and maximum mark before previewing a CSV file.");
  }

  const [headerRow, ...dataRows] = parseCsvRows(text);
  if (!headerRow?.length) throw new TypeError("The CSV file must include a header row.");
  if (dataRows.length > MAX_STUDENT_ROWS) {
    throw new TypeError(`Import up to ${MAX_STUDENT_ROWS} student results at a time.`);
  }
  const headers = headerRow.map((header) => {
    const column = CSV_COLUMNS.get(normalizeHeader(header));
    if (!column) throw new TypeError(`Unknown CSV column "${header.trim()}". Use the provided template headers.`);
    return column;
  });
  if (new Set(headers).size !== headers.length) throw new TypeError("The CSV file contains duplicate column headers.");
  for (const requiredColumn of ["studentId", "score", "status", "remark"]) {
    if (!headers.includes(requiredColumn)) throw new TypeError(`The CSV file must include a "${requiredColumn}" column.`);
  }
  if (!dataRows.length) throw new TypeError("The CSV file has no student rows.");

  const studentsByExternalId = new Map(students.map((student) => [
    String(student.studentId || "").trim().toLowerCase(),
    student
  ]));
  const idCounts = new Map();
  for (const cells of dataRows) {
    const values = Object.fromEntries(headers.map((header, index) => [header, String(cells[index] || "").trim()]));
    const key = String(values.studentId || "").toLowerCase();
    if (key) idCounts.set(key, (idCounts.get(key) || 0) + 1);
  }
  const seenStudentIds = new Set();
  const rows = dataRows.map((cells, index) => {
    const errors = [];
    if (cells.slice(headers.length).some((cell) => cell.trim())) errors.push("This row has more values than the header.");
    const values = Object.fromEntries(headers.map((header, cellIndex) => [header, String(cells[cellIndex] || "").trim()]));
    const externalStudentId = values.studentId || "";
    const key = externalStudentId.toLowerCase();
    const student = studentsByExternalId.get(key);
    const status = String(values.status || "").toLowerCase();
    const rawScore = values.score || "";
    const remark = values.remark || "";

    if (!externalStudentId) errors.push("Student ID is required.");
    if (key && idCounts.get(key) > 1) errors.push("Student ID is duplicated in this file.");
    if (key && seenStudentIds.has(key) && idCounts.get(key) === 1) errors.push("Student ID is duplicated in this file.");
    if (key) seenStudentIds.add(key);
    if (externalStudentId && !student) errors.push("Student ID is not in this section.");
    if (student && values.name && values.name.toLowerCase() !== String(student.name || "").toLowerCase()) {
      errors.push("Student name does not match this section's roster.");
    }
    if (!["scored", "absent", "exempt"].includes(status)) errors.push("Status must be scored, absent, or exempt.");

    let score = 0;
    if (status === "scored") {
      if (!/^(?:\d+(?:\.\d*)?|\.\d+)$/.test(rawScore)) {
        errors.push("Scored results need a numeric mark.");
      } else {
        score = Number(rawScore);
        if (!Number.isFinite(score) || score < 0 || score > Number(maximumScore)) {
          errors.push(`Score must be between zero and ${maximumScore}.`);
        }
      }
    } else if (rawScore) {
      errors.push("Absent and exempt results must not include a numeric mark.");
    }
    if (remark.length > 300) errors.push("Remark must be 300 characters or fewer.");
    if (status === "absent" && remark && remark.toLowerCase() !== "absent") {
      errors.push('Absent remarks are recorded as "Absent".');
    }
    if (status === "exempt" && !remark) errors.push("An exempt result needs a reason.");

    return {
      rowNumber: index + 2,
      externalStudentId,
      studentName: student?.name || values.name || "",
      score: status === "scored" && Number.isFinite(score) ? score : null,
      status,
      remark: status === "absent" ? "Absent" : remark,
      studentId: student?.id || null,
      errors,
      statusLabel: errors.length ? "blocked" : "ready"
    };
  });

  const providedIds = new Set(rows.filter((row) => row.studentId).map((row) => row.studentId));
  const missingStudents = students.filter((student) => !providedIds.has(student.id));
  for (const student of missingStudents) {
    rows.push({
      rowNumber: null,
      externalStudentId: student.studentId,
      studentName: student.name,
      score: null,
      status: "",
      remark: "",
      studentId: student.id,
      errors: ["Student is missing from the CSV file."],
      statusLabel: "blocked"
    });
  }
  const ready = rows.every((row) => row.errors.length === 0);
  const records = ready ? students.map((student) => {
    const row = rows.find((entry) => entry.studentId === student.id);
    return {
      studentId: student.id,
      ...(row.status === "scored" ? { score: row.score } : {}),
      status: row.status,
      remark: row.remark
    };
  }) : [];
  return { rows, missingStudents, records, ready };
}
