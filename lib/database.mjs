import { mkdirSync } from "node:fs";
import { randomUUID } from "node:crypto";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { DatabaseSync } from "node:sqlite";

export const projectRoot = fileURLToPath(new URL("../", import.meta.url));
export const dataDirectory = path.join(projectRoot, "data");

export function createDatabase(databasePath = process.env.DB_PATH) {
  const resolvedPath = databasePath === ":memory:"
    ? databasePath
    : path.resolve(databasePath || path.join(dataDirectory, "campuskavach.sqlite"));

  if (resolvedPath !== ":memory:") {
    mkdirSync(path.dirname(resolvedPath), { recursive: true });
  }

  const database = new DatabaseSync(resolvedPath);
  database.exec(`
    PRAGMA foreign_keys = ON;
    PRAGMA journal_mode = WAL;
    PRAGMA synchronous = NORMAL;
    PRAGMA busy_timeout = 5000;

    CREATE TABLE IF NOT EXISTS institutions (
      id TEXT PRIMARY KEY,
      name TEXT NOT NULL,
      institution_type TEXT NOT NULL DEFAULT 'hostel' CHECK (institution_type IN ('college', 'school', 'hostel')),
      layout_config TEXT NOT NULL DEFAULT '{}',
      features_json TEXT NOT NULL DEFAULT '{"hostelManagement":true,"schoolOperations":true,"feeManagement":true,"parentPortal":true,"locationMonitoring":true}',
      is_active INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0, 1)),
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    );

    CREATE TABLE IF NOT EXISTS users (
      id TEXT PRIMARY KEY,
      email TEXT NOT NULL UNIQUE COLLATE NOCASE,
      password_hash TEXT NOT NULL,
      role TEXT NOT NULL CHECK (role IN ('owner', 'institution')),
      institution_id TEXT REFERENCES institutions(id) ON DELETE CASCADE,
      email_verified INTEGER NOT NULL DEFAULT 1 CHECK (email_verified IN (0, 1)),
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      CHECK (
        (role = 'owner' AND institution_id IS NULL) OR
        (role = 'institution' AND institution_id IS NOT NULL)
      )
    );
    CREATE INDEX IF NOT EXISTS users_institution_idx ON users(institution_id);

    CREATE TABLE IF NOT EXISTS classes (
      id TEXT PRIMARY KEY,
      institution_id TEXT NOT NULL REFERENCES institutions(id) ON DELETE CASCADE,
      name TEXT NOT NULL,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      UNIQUE (institution_id, name)
    );
    CREATE TABLE IF NOT EXISTS sections (
      id TEXT PRIMARY KEY,
      institution_id TEXT NOT NULL REFERENCES institutions(id) ON DELETE CASCADE,
      class_id TEXT NOT NULL REFERENCES classes(id) ON DELETE CASCADE,
      name TEXT NOT NULL,
      is_class_group INTEGER NOT NULL DEFAULT 0 CHECK (is_class_group IN (0, 1)),
      archived_at INTEGER,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      UNIQUE (class_id, name)
    );
    CREATE INDEX IF NOT EXISTS sections_institution_idx ON sections(institution_id, class_id);
    CREATE TABLE IF NOT EXISTS institution_teachers (
      id TEXT PRIMARY KEY,
      institution_id TEXT NOT NULL REFERENCES institutions(id) ON DELETE CASCADE,
      name TEXT NOT NULL,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    );
    CREATE UNIQUE INDEX IF NOT EXISTS institution_teachers_name_lower_idx
      ON institution_teachers(institution_id, LOWER(name));
    CREATE TABLE IF NOT EXISTS class_class_teachers (
      class_id TEXT PRIMARY KEY REFERENCES classes(id) ON DELETE CASCADE,
      institution_id TEXT NOT NULL REFERENCES institutions(id) ON DELETE CASCADE,
      teacher_id TEXT NOT NULL REFERENCES institution_teachers(id) ON DELETE CASCADE,
      assigned_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    );
    CREATE INDEX IF NOT EXISTS class_class_teachers_teacher_idx ON class_class_teachers(teacher_id);
    CREATE TABLE IF NOT EXISTS section_class_teachers (
      section_id TEXT PRIMARY KEY REFERENCES sections(id) ON DELETE CASCADE,
      institution_id TEXT NOT NULL REFERENCES institutions(id) ON DELETE CASCADE,
      teacher_id TEXT NOT NULL REFERENCES institution_teachers(id) ON DELETE CASCADE,
      assigned_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    );
    CREATE INDEX IF NOT EXISTS section_class_teachers_teacher_idx ON section_class_teachers(teacher_id);
    CREATE TABLE IF NOT EXISTS section_subject_teachers (
      id TEXT PRIMARY KEY,
      institution_id TEXT NOT NULL REFERENCES institutions(id) ON DELETE CASCADE,
      section_id TEXT NOT NULL REFERENCES sections(id) ON DELETE CASCADE,
      teacher_id TEXT NOT NULL REFERENCES institution_teachers(id) ON DELETE CASCADE,
      subject TEXT NOT NULL,
      subject_key TEXT NOT NULL,
      assigned_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      UNIQUE (section_id, subject_key)
    );
    CREATE INDEX IF NOT EXISTS section_subject_teachers_teacher_idx
      ON section_subject_teachers(institution_id, teacher_id);
    CREATE TABLE IF NOT EXISTS teacher_accounts (
      teacher_id TEXT PRIMARY KEY REFERENCES institution_teachers(id) ON DELETE CASCADE,
      email TEXT NOT NULL UNIQUE COLLATE NOCASE,
      password_hash TEXT,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    );
    CREATE TABLE IF NOT EXISTS teacher_setup_tokens (
      token_hash TEXT PRIMARY KEY,
      teacher_id TEXT NOT NULL REFERENCES institution_teachers(id) ON DELETE CASCADE,
      expires_at INTEGER NOT NULL,
      used_at INTEGER,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    );
    CREATE INDEX IF NOT EXISTS teacher_setup_tokens_expiry_idx ON teacher_setup_tokens(expires_at);
    CREATE TABLE IF NOT EXISTS teacher_sessions (
      token_hash TEXT PRIMARY KEY,
      teacher_id TEXT NOT NULL REFERENCES institution_teachers(id) ON DELETE CASCADE,
      institution_id TEXT NOT NULL REFERENCES institutions(id) ON DELETE CASCADE,
      expires_at INTEGER NOT NULL,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    );
    CREATE INDEX IF NOT EXISTS teacher_sessions_expiry_idx ON teacher_sessions(expires_at);
    CREATE TABLE IF NOT EXISTS class_announcements (
      id TEXT PRIMARY KEY,
      institution_id TEXT NOT NULL REFERENCES institutions(id) ON DELETE CASCADE,
      section_id TEXT NOT NULL REFERENCES sections(id) ON DELETE CASCADE,
      teacher_id TEXT REFERENCES institution_teachers(id) ON DELETE SET NULL,
      title TEXT NOT NULL,
      message TEXT NOT NULL,
      created_at INTEGER NOT NULL
    );
    CREATE INDEX IF NOT EXISTS class_announcements_section_idx
      ON class_announcements(institution_id, section_id, created_at DESC);

    CREATE TABLE IF NOT EXISTS parent_records (
      id TEXT PRIMARY KEY,
      institution_id TEXT NOT NULL REFERENCES institutions(id) ON DELETE CASCADE,
      match_fingerprint TEXT NOT NULL UNIQUE,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    );
    CREATE INDEX IF NOT EXISTS parent_records_institution_idx ON parent_records(institution_id);
    CREATE TABLE IF NOT EXISTS push_tokens (
      token_hash TEXT PRIMARY KEY,
      institution_id TEXT NOT NULL REFERENCES institutions(id) ON DELETE CASCADE,
      recipient_type TEXT NOT NULL CHECK (recipient_type IN ('parent', 'teacher', 'staff')),
      recipient_id TEXT NOT NULL,
      token_ciphertext TEXT NOT NULL,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    );
    CREATE INDEX IF NOT EXISTS push_tokens_recipient_idx
      ON push_tokens(institution_id, recipient_type, recipient_id);
    CREATE TABLE IF NOT EXISTS push_delivery_log (
      token_hash TEXT NOT NULL REFERENCES push_tokens(token_hash) ON DELETE CASCADE,
      event_key TEXT NOT NULL,
      created_at INTEGER NOT NULL,
      PRIMARY KEY (token_hash, event_key)
    );

    CREATE TABLE IF NOT EXISTS students (
      id TEXT PRIMARY KEY,
      institution_id TEXT NOT NULL REFERENCES institutions(id) ON DELETE CASCADE,
      student_id TEXT NOT NULL,
      class_id TEXT REFERENCES classes(id) ON DELETE SET NULL,
      section_id TEXT REFERENCES sections(id) ON DELETE SET NULL,
      ble_tag_id TEXT,
      name TEXT NOT NULL,
      room TEXT NOT NULL DEFAULT '',
      parent_name TEXT NOT NULL DEFAULT '',
      parent_phone TEXT NOT NULL DEFAULT '',
      reminder_consent INTEGER NOT NULL DEFAULT 0 CHECK (reminder_consent IN (0, 1)),
      fee TEXT NOT NULL DEFAULT '₹0',
      status TEXT NOT NULL DEFAULT 'Inside' CHECK (status IN ('Inside', 'Outside')),
      outside_since INTEGER,
      archived_at INTEGER,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      UNIQUE (institution_id, student_id)
    );
    CREATE INDEX IF NOT EXISTS students_institution_idx ON students(institution_id);
    CREATE UNIQUE INDEX IF NOT EXISTS students_institution_student_id_nocase_idx ON students(institution_id, student_id COLLATE NOCASE);
    CREATE TABLE IF NOT EXISTS student_enrollments (
      id TEXT PRIMARY KEY,
      institution_id TEXT NOT NULL REFERENCES institutions(id) ON DELETE CASCADE,
      student_id TEXT NOT NULL REFERENCES students(id) ON DELETE CASCADE,
      class_id TEXT NOT NULL REFERENCES classes(id),
      section_id TEXT NOT NULL REFERENCES sections(id),
      started_at INTEGER NOT NULL,
      ended_at INTEGER,
      CHECK (ended_at IS NULL OR ended_at > started_at)
    );
    CREATE INDEX IF NOT EXISTS student_enrollments_section_time_idx ON student_enrollments(institution_id, section_id, started_at, ended_at);
    CREATE TABLE IF NOT EXISTS teacher_attendance_records (
      id TEXT PRIMARY KEY,
      institution_id TEXT NOT NULL REFERENCES institutions(id) ON DELETE CASCADE,
      section_id TEXT NOT NULL REFERENCES sections(id) ON DELETE CASCADE,
      student_id TEXT NOT NULL REFERENCES students(id) ON DELETE CASCADE,
      teacher_id TEXT REFERENCES institution_teachers(id) ON DELETE SET NULL,
      attendance_date TEXT NOT NULL,
      status TEXT NOT NULL CHECK (status IN ('present', 'absent', 'late', 'excused')),
      note TEXT NOT NULL DEFAULT '',
      created_at INTEGER NOT NULL,
      updated_at INTEGER NOT NULL,
      UNIQUE (section_id, student_id, attendance_date)
    );
    CREATE INDEX IF NOT EXISTS teacher_attendance_section_date_idx
      ON teacher_attendance_records(institution_id, section_id, attendance_date);
    CREATE TABLE IF NOT EXISTS teacher_attendance_audit (
      id TEXT PRIMARY KEY,
      institution_id TEXT NOT NULL REFERENCES institutions(id) ON DELETE CASCADE,
      section_id TEXT NOT NULL REFERENCES sections(id) ON DELETE CASCADE,
      student_id TEXT NOT NULL REFERENCES students(id) ON DELETE CASCADE,
      teacher_id TEXT REFERENCES institution_teachers(id) ON DELETE SET NULL,
      attendance_date TEXT NOT NULL,
      previous_status TEXT,
      new_status TEXT NOT NULL CHECK (new_status IN ('present', 'absent', 'late', 'excused')),
      previous_note TEXT NOT NULL DEFAULT '',
      new_note TEXT NOT NULL DEFAULT '',
      changed_at INTEGER NOT NULL
    );
    CREATE INDEX IF NOT EXISTS teacher_attendance_audit_section_date_idx
      ON teacher_attendance_audit(institution_id, section_id, attendance_date, changed_at DESC);
    CREATE TABLE IF NOT EXISTS teacher_attendance_registers (
      id TEXT PRIMARY KEY,
      institution_id TEXT NOT NULL REFERENCES institutions(id) ON DELETE CASCADE,
      section_id TEXT NOT NULL REFERENCES sections(id) ON DELETE CASCADE,
      attendance_date TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'draft' CHECK (status IN ('draft', 'submitted', 'locked')),
      submitted_by TEXT REFERENCES institution_teachers(id) ON DELETE SET NULL,
      submitted_at INTEGER,
      locked_by TEXT REFERENCES users(id) ON DELETE SET NULL,
      locked_at INTEGER,
      updated_at INTEGER NOT NULL,
      UNIQUE (section_id, attendance_date)
    );
    CREATE INDEX IF NOT EXISTS teacher_attendance_registers_institution_date_idx
      ON teacher_attendance_registers(institution_id, attendance_date DESC, status);
    CREATE TABLE IF NOT EXISTS teacher_attendance_register_events (
      id TEXT PRIMARY KEY,
      institution_id TEXT NOT NULL REFERENCES institutions(id) ON DELETE CASCADE,
      section_id TEXT NOT NULL REFERENCES sections(id) ON DELETE CASCADE,
      attendance_date TEXT NOT NULL,
      action TEXT NOT NULL CHECK (action IN ('submitted', 'locked', 'reopened')),
      actor_type TEXT NOT NULL CHECK (actor_type IN ('teacher', 'institution')),
      actor_id TEXT NOT NULL,
      reason TEXT NOT NULL DEFAULT '',
      occurred_at INTEGER NOT NULL
    );
    CREATE INDEX IF NOT EXISTS teacher_attendance_register_events_idx
      ON teacher_attendance_register_events(institution_id, section_id, attendance_date, occurred_at DESC);
    CREATE TABLE IF NOT EXISTS teacher_progress_records (
      id TEXT PRIMARY KEY,
      institution_id TEXT NOT NULL REFERENCES institutions(id) ON DELETE CASCADE,
      section_id TEXT REFERENCES sections(id) ON DELETE SET NULL,
      student_id TEXT NOT NULL REFERENCES students(id) ON DELETE CASCADE,
      teacher_id TEXT REFERENCES institution_teachers(id) ON DELETE SET NULL,
      subject TEXT NOT NULL,
      assessment TEXT NOT NULL,
      assessment_date TEXT NOT NULL,
      score REAL,
      maximum_score REAL,
      observation TEXT NOT NULL,
      created_at INTEGER NOT NULL,
      CHECK ((score IS NULL AND maximum_score IS NULL) OR (score >= 0 AND maximum_score > 0 AND score <= maximum_score))
    );
    CREATE INDEX IF NOT EXISTS teacher_progress_section_date_idx
      ON teacher_progress_records(institution_id, section_id, assessment_date DESC);
    CREATE TABLE IF NOT EXISTS teacher_term_marks (
      id TEXT PRIMARY KEY,
      institution_id TEXT NOT NULL REFERENCES institutions(id) ON DELETE CASCADE,
      section_id TEXT NOT NULL REFERENCES sections(id) ON DELETE CASCADE,
      student_id TEXT NOT NULL REFERENCES students(id) ON DELETE CASCADE,
      teacher_id TEXT REFERENCES institution_teachers(id) ON DELETE SET NULL,
      term TEXT NOT NULL,
      term_key TEXT NOT NULL,
      subject TEXT NOT NULL,
      subject_key TEXT NOT NULL,
      score REAL NOT NULL,
      maximum_score REAL NOT NULL,
      pass_mark REAL NOT NULL,
      status TEXT NOT NULL DEFAULT 'scored' CHECK (status IN ('scored', 'absent', 'exempt')),
      remark TEXT NOT NULL DEFAULT '',
      created_at INTEGER NOT NULL,
      updated_at INTEGER NOT NULL,
      UNIQUE (section_id, term_key, subject_key, student_id),
      CHECK (score >= 0 AND maximum_score > 0 AND score <= maximum_score),
      CHECK (pass_mark >= 0 AND pass_mark <= maximum_score)
    );
    CREATE INDEX IF NOT EXISTS teacher_term_marks_section_term_idx
      ON teacher_term_marks(institution_id, section_id, term_key, subject_key);
    CREATE TABLE IF NOT EXISTS teacher_term_subjects (
      id TEXT PRIMARY KEY,
      institution_id TEXT NOT NULL REFERENCES institutions(id) ON DELETE CASCADE,
      section_id TEXT NOT NULL REFERENCES sections(id) ON DELETE CASCADE,
      term TEXT NOT NULL,
      term_key TEXT NOT NULL,
      subject TEXT NOT NULL,
      subject_key TEXT NOT NULL,
      created_at INTEGER NOT NULL,
      UNIQUE (section_id, term_key, subject_key)
    );
    CREATE INDEX IF NOT EXISTS teacher_term_subjects_section_term_idx
      ON teacher_term_subjects(institution_id, section_id, term_key);
    CREATE TABLE IF NOT EXISTS teacher_terms (
      id TEXT PRIMARY KEY,
      institution_id TEXT NOT NULL REFERENCES institutions(id) ON DELETE CASCADE,
      section_id TEXT NOT NULL REFERENCES sections(id) ON DELETE CASCADE,
      term TEXT NOT NULL,
      term_key TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'draft' CHECK (status IN ('draft', 'locked')),
      locked_by TEXT REFERENCES users(id) ON DELETE SET NULL,
      lock_reason TEXT NOT NULL DEFAULT '',
      locked_at INTEGER,
      created_at INTEGER NOT NULL,
      updated_at INTEGER NOT NULL,
      UNIQUE (section_id, term_key)
    );
    CREATE INDEX IF NOT EXISTS teacher_terms_institution_section_idx
      ON teacher_terms(institution_id, section_id, updated_at DESC);
    CREATE TABLE IF NOT EXISTS teacher_term_mark_audit (
      id TEXT PRIMARY KEY,
      institution_id TEXT NOT NULL REFERENCES institutions(id) ON DELETE CASCADE,
      section_id TEXT NOT NULL,
      term TEXT NOT NULL,
      term_key TEXT NOT NULL,
      action TEXT NOT NULL CHECK (action IN ('mark_saved', 'term_locked', 'term_unlocked')),
      actor_type TEXT NOT NULL CHECK (actor_type IN ('teacher', 'institution')),
      actor_id TEXT NOT NULL,
      student_id TEXT,
      subject TEXT,
      previous_data TEXT,
      new_data TEXT,
      reason TEXT NOT NULL DEFAULT '',
      occurred_at INTEGER NOT NULL
    );
    CREATE INDEX IF NOT EXISTS teacher_term_mark_audit_term_idx
      ON teacher_term_mark_audit(institution_id, section_id, term_key, occurred_at DESC);
    CREATE TABLE IF NOT EXISTS teacher_referrals (
      id TEXT PRIMARY KEY,
      institution_id TEXT NOT NULL REFERENCES institutions(id) ON DELETE CASCADE,
      section_id TEXT REFERENCES sections(id) ON DELETE SET NULL,
      student_id TEXT REFERENCES students(id) ON DELETE SET NULL,
      teacher_id TEXT REFERENCES institution_teachers(id) ON DELETE SET NULL,
      category TEXT NOT NULL CHECK (category IN ('academic', 'wellbeing', 'behavior', 'other')),
      priority TEXT NOT NULL CHECK (priority IN ('low', 'normal', 'urgent')),
      details TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'open' CHECK (status IN ('open', 'resolved')),
      resolution_note TEXT NOT NULL DEFAULT '',
      created_at INTEGER NOT NULL,
      resolved_at INTEGER,
      resolved_by TEXT REFERENCES users(id) ON DELETE SET NULL
    );
    CREATE INDEX IF NOT EXISTS teacher_referrals_institution_status_idx
      ON teacher_referrals(institution_id, status, created_at DESC);
    CREATE INDEX IF NOT EXISTS teacher_referrals_teacher_idx ON teacher_referrals(teacher_id, created_at DESC);

    CREATE TABLE IF NOT EXISTS admission_applications (
      id TEXT PRIMARY KEY,
      institution_id TEXT NOT NULL REFERENCES institutions(id) ON DELETE CASCADE,
      reference_number TEXT NOT NULL,
      academic_year TEXT NOT NULL,
      student_name TEXT NOT NULL,
      date_of_birth TEXT,
      requested_class TEXT NOT NULL,
      previous_school TEXT NOT NULL DEFAULT '',
      guardian_name TEXT NOT NULL,
      guardian_mobile TEXT NOT NULL,
      guardian_email TEXT NOT NULL DEFAULT '',
      application_note TEXT NOT NULL DEFAULT '',
      application_source TEXT NOT NULL CHECK (application_source IN ('public', 'staff')),
      status TEXT NOT NULL DEFAULT 'submitted' CHECK (status IN ('submitted', 'under_review', 'offered', 'waitlisted', 'declined', 'accepted', 'enrolled', 'withdrawn')),
      review_note TEXT NOT NULL DEFAULT '',
      created_by TEXT REFERENCES users(id) ON DELETE SET NULL,
      reviewed_by TEXT REFERENCES users(id) ON DELETE SET NULL,
      reviewed_at INTEGER,
      enrolled_student_id TEXT REFERENCES students(id) ON DELETE SET NULL,
      created_at INTEGER NOT NULL,
      updated_at INTEGER NOT NULL,
      UNIQUE (institution_id, reference_number)
    );
    CREATE INDEX IF NOT EXISTS admission_applications_institution_status_idx
      ON admission_applications(institution_id, status, updated_at DESC);

    CREATE TABLE IF NOT EXISTS campus_zones (
      id TEXT PRIMARY KEY,
      institution_id TEXT NOT NULL REFERENCES institutions(id) ON DELETE CASCADE,
      name TEXT NOT NULL,
      zone_type TEXT NOT NULL CHECK (zone_type IN ('gate', 'classroom', 'ground', 'library', 'bus', 'other')),
      is_active INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0, 1)),
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      UNIQUE (institution_id, name)
    );
    CREATE TABLE IF NOT EXISTS timetable_periods (
      id TEXT PRIMARY KEY,
      institution_id TEXT NOT NULL REFERENCES institutions(id) ON DELETE CASCADE,
      section_id TEXT NOT NULL REFERENCES sections(id) ON DELETE CASCADE,
      zone_id TEXT REFERENCES campus_zones(id) ON DELETE SET NULL,
      subject TEXT NOT NULL,
      teacher_name TEXT NOT NULL DEFAULT '',
      day_of_week INTEGER NOT NULL CHECK (day_of_week BETWEEN 0 AND 6),
      starts_at TEXT NOT NULL,
      ends_at TEXT NOT NULL,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      CHECK (ends_at > starts_at)
    );
    CREATE INDEX IF NOT EXISTS timetable_periods_schedule_idx ON timetable_periods(institution_id, day_of_week, starts_at);

    CREATE TABLE IF NOT EXISTS zone_events (
      id TEXT PRIMARY KEY,
      institution_id TEXT NOT NULL REFERENCES institutions(id) ON DELETE CASCADE,
      student_id TEXT NOT NULL REFERENCES students(id) ON DELETE CASCADE,
      zone_id TEXT NOT NULL REFERENCES campus_zones(id) ON DELETE CASCADE,
      source_event_id TEXT NOT NULL,
      event_type TEXT NOT NULL CHECK (event_type IN ('ENTER', 'EXIT')),
      occurred_at INTEGER NOT NULL,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      UNIQUE (institution_id, source_event_id)
    );
    CREATE INDEX IF NOT EXISTS zone_events_student_time_idx ON zone_events(institution_id, student_id, occurred_at);
    CREATE INDEX IF NOT EXISTS zone_events_zone_time_idx ON zone_events(institution_id, zone_id, occurred_at);

    CREATE TABLE IF NOT EXISTS zone_reader_heartbeats (
      id TEXT PRIMARY KEY,
      institution_id TEXT NOT NULL REFERENCES institutions(id) ON DELETE CASCADE,
      zone_id TEXT NOT NULL REFERENCES campus_zones(id) ON DELETE CASCADE,
      gateway_id TEXT NOT NULL,
      last_seen_at INTEGER NOT NULL,
      UNIQUE (institution_id, zone_id, gateway_id)
    );
    CREATE INDEX IF NOT EXISTS zone_reader_heartbeat_zone_idx
      ON zone_reader_heartbeats(institution_id, zone_id, last_seen_at DESC);

    CREATE TABLE IF NOT EXISTS classroom_presence_alerts (
      id TEXT PRIMARY KEY,
      institution_id TEXT NOT NULL REFERENCES institutions(id) ON DELETE CASCADE,
      section_id TEXT NOT NULL REFERENCES sections(id) ON DELETE CASCADE,
      timetable_period_id TEXT NOT NULL REFERENCES timetable_periods(id) ON DELETE CASCADE,
      attendance_date TEXT NOT NULL,
      subject_key TEXT NOT NULL,
      student_id TEXT REFERENCES students(id) ON DELETE CASCADE,
      alert_type TEXT NOT NULL CHECK (alert_type IN ('student_not_detected', 'unexpected_student', 'reader_offline')),
      status TEXT NOT NULL CHECK (status IN ('active', 'acknowledged', 'resolved')),
      acknowledged_at INTEGER,
      acknowledged_by TEXT REFERENCES institution_teachers(id) ON DELETE SET NULL,
      resolved_at INTEGER,
      created_at INTEGER NOT NULL,
      updated_at INTEGER NOT NULL,
      UNIQUE (timetable_period_id, attendance_date, subject_key, alert_type)
    );
    CREATE INDEX IF NOT EXISTS classroom_presence_alerts_section_idx
      ON classroom_presence_alerts(institution_id, section_id, attendance_date, status, updated_at DESC);

    CREATE TABLE IF NOT EXISTS leave_requests (
      id TEXT PRIMARY KEY,
      institution_id TEXT NOT NULL REFERENCES institutions(id) ON DELETE CASCADE,
      student_id TEXT NOT NULL REFERENCES students(id) ON DELETE CASCADE,
      parent_record_id TEXT NOT NULL REFERENCES parent_records(id) ON DELETE CASCADE,
      leave_type TEXT NOT NULL DEFAULT 'personal',
      starts_at INTEGER NOT NULL,
      ends_at INTEGER NOT NULL,
      reason TEXT NOT NULL,
      pickup_person TEXT NOT NULL DEFAULT '',
      pickup_phone TEXT NOT NULL DEFAULT '',
      status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'approved', 'declined')),
      review_note TEXT NOT NULL DEFAULT '',
      reviewed_by TEXT REFERENCES users(id) ON DELETE SET NULL,
      reviewed_at INTEGER,
      created_at INTEGER NOT NULL,
      CHECK (ends_at > starts_at)
    );
    CREATE INDEX IF NOT EXISTS leave_requests_institution_idx ON leave_requests(institution_id, status, starts_at);
    CREATE INDEX IF NOT EXISTS leave_requests_parent_idx ON leave_requests(parent_record_id, created_at DESC);

    CREATE TABLE IF NOT EXISTS parent_location_consents (
      id TEXT PRIMARY KEY,
      institution_id TEXT NOT NULL REFERENCES institutions(id) ON DELETE CASCADE,
      parent_record_id TEXT NOT NULL REFERENCES parent_records(id) ON DELETE CASCADE,
      student_id TEXT NOT NULL REFERENCES students(id) ON DELETE CASCADE,
      granted INTEGER NOT NULL DEFAULT 0 CHECK (granted IN (0, 1)),
      updated_at INTEGER NOT NULL,
      UNIQUE (parent_record_id, student_id)
    );
    CREATE TABLE IF NOT EXISTS transport_routes (
      id TEXT PRIMARY KEY,
      institution_id TEXT NOT NULL REFERENCES institutions(id) ON DELETE CASCADE,
      name TEXT NOT NULL,
      created_at INTEGER NOT NULL,
      UNIQUE (institution_id, name)
    );
    CREATE TABLE IF NOT EXISTS transport_buses (
      id TEXT PRIMARY KEY,
      institution_id TEXT NOT NULL REFERENCES institutions(id) ON DELETE CASCADE,
      route_id TEXT NOT NULL REFERENCES transport_routes(id) ON DELETE CASCADE,
      vehicle_number TEXT NOT NULL,
      created_at INTEGER NOT NULL,
      UNIQUE (institution_id, vehicle_number)
    );
    CREATE INDEX IF NOT EXISTS transport_buses_route_idx ON transport_buses(institution_id, route_id);
    CREATE TABLE IF NOT EXISTS transport_stops (
      id TEXT PRIMARY KEY,
      institution_id TEXT NOT NULL REFERENCES institutions(id) ON DELETE CASCADE,
      route_id TEXT NOT NULL REFERENCES transport_routes(id) ON DELETE CASCADE,
      name TEXT NOT NULL,
      stop_order INTEGER NOT NULL CHECK (stop_order > 0),
      scheduled_arrival_time TEXT NOT NULL,
      latitude REAL NOT NULL CHECK (latitude BETWEEN -90 AND 90),
      longitude REAL NOT NULL CHECK (longitude BETWEEN -180 AND 180),
      UNIQUE (route_id, stop_order),
      UNIQUE (route_id, name)
    );
    CREATE TABLE IF NOT EXISTS student_transport_assignments (
      student_id TEXT PRIMARY KEY REFERENCES students(id) ON DELETE CASCADE,
      institution_id TEXT NOT NULL REFERENCES institutions(id) ON DELETE CASCADE,
      bus_id TEXT NOT NULL REFERENCES transport_buses(id) ON DELETE CASCADE,
      stop_id TEXT NOT NULL REFERENCES transport_stops(id) ON DELETE CASCADE,
      updated_by TEXT REFERENCES users(id) ON DELETE SET NULL,
      updated_at INTEGER NOT NULL
    );
    CREATE INDEX IF NOT EXISTS student_transport_assignments_institution_idx
      ON student_transport_assignments(institution_id, bus_id);
    CREATE TABLE IF NOT EXISTS bus_latest_locations (
      institution_id TEXT NOT NULL REFERENCES institutions(id) ON DELETE CASCADE,
      bus_id TEXT NOT NULL REFERENCES transport_buses(id) ON DELETE CASCADE,
      source_event_id TEXT NOT NULL,
      latitude REAL NOT NULL CHECK (latitude BETWEEN -90 AND 90),
      longitude REAL NOT NULL CHECK (longitude BETWEEN -180 AND 180),
      occurred_at INTEGER NOT NULL,
      PRIMARY KEY (institution_id, bus_id),
      UNIQUE (institution_id, source_event_id)
    );
    CREATE TABLE IF NOT EXISTS parent_transport_consents (
      institution_id TEXT NOT NULL REFERENCES institutions(id) ON DELETE CASCADE,
      parent_record_id TEXT NOT NULL REFERENCES parent_records(id) ON DELETE CASCADE,
      student_id TEXT NOT NULL REFERENCES students(id) ON DELETE CASCADE,
      granted INTEGER NOT NULL DEFAULT 0 CHECK (granted IN (0, 1)),
      updated_at INTEGER NOT NULL,
      PRIMARY KEY (parent_record_id, student_id)
    );

    CREATE TABLE IF NOT EXISTS fee_cycles (
      id TEXT PRIMARY KEY,
      institution_id TEXT NOT NULL REFERENCES institutions(id) ON DELETE CASCADE,
      student_id TEXT NOT NULL REFERENCES students(id) ON DELETE CASCADE,
      due_date TEXT NOT NULL,
      amount_paise INTEGER NOT NULL CHECK (amount_paise > 0),
      status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'paid')),
      paid_at INTEGER,
      last_reminder_attempt_at INTEGER,
      reminders_sent INTEGER NOT NULL DEFAULT 0,
      last_reminder_error TEXT NOT NULL DEFAULT '',
      created_at INTEGER NOT NULL,
      UNIQUE (student_id, due_date)
    );
    CREATE INDEX IF NOT EXISTS fee_cycles_institution_due_idx ON fee_cycles(institution_id, due_date, status);

    CREATE TABLE IF NOT EXISTS fee_payment_records (
      id TEXT PRIMARY KEY,
      institution_id TEXT NOT NULL REFERENCES institutions(id) ON DELETE CASCADE,
      student_id TEXT NOT NULL REFERENCES students(id) ON DELETE CASCADE,
      fee_cycle_id TEXT NOT NULL UNIQUE REFERENCES fee_cycles(id) ON DELETE CASCADE,
      amount_paise INTEGER NOT NULL CHECK (amount_paise > 0),
      payment_method TEXT NOT NULL CHECK (payment_method IN ('cash', 'upi', 'bank_transfer', 'cheque', 'other', 'unspecified', 'legacy')),
      reference TEXT NOT NULL DEFAULT '',
      note TEXT NOT NULL DEFAULT '',
      received_at INTEGER,
      recorded_by TEXT REFERENCES users(id) ON DELETE SET NULL
    );
    CREATE INDEX IF NOT EXISTS fee_payment_records_institution_received_idx
      ON fee_payment_records(institution_id, received_at DESC, id DESC);
    CREATE INDEX IF NOT EXISTS fee_payment_records_student_received_idx
      ON fee_payment_records(student_id, received_at DESC, id DESC);
    INSERT INTO fee_payment_records
      (id, institution_id, student_id, fee_cycle_id, amount_paise, payment_method, reference, note,
       received_at, recorded_by)
    SELECT 'legacy:' || fee_cycles.id, fee_cycles.institution_id, fee_cycles.student_id, fee_cycles.id,
           fee_cycles.amount_paise, 'legacy', '', 'Legacy payment; method and recorder were not captured.',
           fee_cycles.paid_at, NULL
    FROM fee_cycles
    WHERE fee_cycles.status = 'paid'
    ON CONFLICT DO NOTHING;

    CREATE TABLE IF NOT EXISTS fee_responses (
      id TEXT PRIMARY KEY,
      institution_id TEXT NOT NULL REFERENCES institutions(id) ON DELETE CASCADE,
      student_id TEXT NOT NULL REFERENCES students(id) ON DELETE CASCADE,
      parent_record_id TEXT NOT NULL REFERENCES parent_records(id) ON DELETE CASCADE,
      fee_cycle_id TEXT NOT NULL REFERENCES fee_cycles(id) ON DELETE CASCADE,
      remark TEXT NOT NULL DEFAULT '',
      expected_payment_date TEXT,
      created_at INTEGER NOT NULL,
      updated_at INTEGER NOT NULL
    );
    CREATE INDEX IF NOT EXISTS fee_responses_cycle_idx ON fee_responses(fee_cycle_id, updated_at DESC);
    CREATE INDEX IF NOT EXISTS fee_responses_institution_idx ON fee_responses(institution_id, expected_payment_date);

    CREATE TABLE IF NOT EXISTS attendance_events (
      id TEXT PRIMARY KEY,
      institution_id TEXT NOT NULL REFERENCES institutions(id) ON DELETE CASCADE,
      student_id TEXT NOT NULL REFERENCES students(id) ON DELETE CASCADE,
      source_event_id TEXT NOT NULL,
      event_type TEXT NOT NULL CHECK (event_type IN ('IN', 'OUT')),
      occurred_at INTEGER NOT NULL,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      UNIQUE (institution_id, source_event_id)
    );
    CREATE INDEX IF NOT EXISTS attendance_events_student_idx ON attendance_events(student_id, occurred_at);

    CREATE TABLE IF NOT EXISTS attendance_alerts (
      id TEXT PRIMARY KEY,
      institution_id TEXT NOT NULL REFERENCES institutions(id) ON DELETE CASCADE,
      student_id TEXT NOT NULL REFERENCES students(id) ON DELETE CASCADE,
      episode_started_at INTEGER NOT NULL,
      alert_type TEXT NOT NULL CHECK (alert_type IN ('warden_2h', 'parent_4h')),
      delivery_status TEXT NOT NULL DEFAULT 'pending' CHECK (delivery_status IN ('pending', 'sent', 'not_applicable')),
      created_at INTEGER NOT NULL,
      acknowledged_at INTEGER,
      UNIQUE (student_id, episode_started_at, alert_type)
    );
    CREATE INDEX IF NOT EXISTS attendance_alerts_institution_idx ON attendance_alerts(institution_id, created_at DESC);

    CREATE TABLE IF NOT EXISTS permission_requests (
      id TEXT PRIMARY KEY,
      institution_id TEXT NOT NULL REFERENCES institutions(id) ON DELETE CASCADE,
      student_id TEXT NOT NULL REFERENCES students(id) ON DELETE CASCADE,
      parent_record_id TEXT NOT NULL REFERENCES parent_records(id) ON DELETE CASCADE,
      requested_from INTEGER NOT NULL,
      requested_until INTEGER NOT NULL,
      reason TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'approved', 'declined')),
      reviewed_by TEXT REFERENCES users(id) ON DELETE SET NULL,
      review_note TEXT NOT NULL DEFAULT '',
      created_at INTEGER NOT NULL,
      reviewed_at INTEGER,
      CHECK (requested_until > requested_from)
    );
    CREATE INDEX IF NOT EXISTS permission_requests_institution_idx ON permission_requests(institution_id, status, created_at DESC);
    CREATE INDEX IF NOT EXISTS permission_requests_parent_idx ON permission_requests(parent_record_id, created_at DESC);

    CREATE TABLE IF NOT EXISTS sessions (
      token_hash TEXT PRIMARY KEY,
      role TEXT NOT NULL CHECK (role IN ('owner', 'institution', 'parent')),
      user_id TEXT REFERENCES users(id) ON DELETE CASCADE,
      parent_record_id TEXT REFERENCES parent_records(id) ON DELETE CASCADE,
      institution_id TEXT REFERENCES institutions(id) ON DELETE CASCADE,
      expires_at INTEGER NOT NULL,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
      CHECK (
        (role = 'owner' AND user_id IS NOT NULL AND parent_record_id IS NULL) OR
        (role = 'institution' AND user_id IS NOT NULL AND parent_record_id IS NULL AND institution_id IS NOT NULL) OR
        (role = 'parent' AND user_id IS NULL AND parent_record_id IS NOT NULL AND institution_id IS NOT NULL)
      )
    );
    CREATE INDEX IF NOT EXISTS sessions_expiry_idx ON sessions(expires_at);
  `);

  ensureColumn(database, "institutions", "institution_type", "TEXT NOT NULL DEFAULT 'hostel' CHECK (institution_type IN ('college', 'school', 'hostel'))");
  ensureColumn(database, "institutions", "features_json", "TEXT NOT NULL DEFAULT '{\"hostelManagement\":true,\"schoolOperations\":true,\"feeManagement\":true,\"parentPortal\":true,\"locationMonitoring\":true}'");
  ensureColumn(database, "institutions", "layout_config", "TEXT NOT NULL DEFAULT '{}' ");
  ensureColumn(database, "institutions", "is_active", "INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0, 1))");
  ensureColumn(database, "users", "email_verified", "INTEGER NOT NULL DEFAULT 1 CHECK (email_verified IN (0, 1))");
  ensureColumn(database, "sections", "is_class_group", "INTEGER NOT NULL DEFAULT 0 CHECK (is_class_group IN (0, 1))");
  ensureColumn(database, "sections", "archived_at", "INTEGER");
  database.exec("CREATE UNIQUE INDEX IF NOT EXISTS sections_one_class_group_idx ON sections(class_id) WHERE is_class_group = 1");
  ensureColumn(database, "teacher_term_marks", "status", "TEXT NOT NULL DEFAULT 'scored' CHECK (status IN ('scored', 'absent', 'exempt'))");
  ensureColumn(database, "teacher_term_marks", "remark", "TEXT NOT NULL DEFAULT ''");
  database.exec(`
    INSERT OR IGNORE INTO teacher_terms
      (id, institution_id, section_id, term, term_key, status, created_at, updated_at)
    SELECT section_id || ':' || term_key, institution_id, section_id, MIN(term), term_key, 'draft',
           MIN(created_at), MAX(updated_at)
    FROM teacher_term_marks
    GROUP BY institution_id, section_id, term_key
  `);
  ensureColumn(database, "students", "joining_date", "TEXT");
  ensureColumn(database, "students", "monthly_fee_paise", "INTEGER NOT NULL DEFAULT 0 CHECK (monthly_fee_paise >= 0)");
  ensureColumn(database, "students", "bed_number", "INTEGER");
  ensureColumn(database, "students", "ble_tag_id", "TEXT");
  ensureColumn(database, "students", "class_id", "TEXT REFERENCES classes(id) ON DELETE SET NULL");
  ensureColumn(database, "students", "section_id", "TEXT REFERENCES sections(id) ON DELETE SET NULL");
  ensureColumn(database, "students", "archived_at", "INTEGER");
  ensureColumn(database, "students", "parent_contact_fingerprint", "TEXT");
  const bleTagIndex = database.prepare("SELECT sql FROM sqlite_master WHERE type = 'index' AND name = 'students_institution_ble_tag_lower_idx'").get();
  if (bleTagIndex && !/archived_at\s+IS\s+NULL/i.test(bleTagIndex.sql || "")) {
    database.exec("DROP INDEX students_institution_ble_tag_lower_idx");
  }
  database.exec("CREATE UNIQUE INDEX IF NOT EXISTS students_institution_ble_tag_lower_idx ON students(institution_id, LOWER(ble_tag_id)) WHERE archived_at IS NULL AND ble_tag_id IS NOT NULL AND TRIM(ble_tag_id) != ''");
  database.exec("CREATE INDEX IF NOT EXISTS students_section_idx ON students(institution_id, section_id)");
  database.exec("CREATE INDEX IF NOT EXISTS students_archive_idx ON students(institution_id, archived_at)");
  database.exec("CREATE UNIQUE INDEX IF NOT EXISTS student_enrollments_active_student_idx ON student_enrollments(student_id) WHERE ended_at IS NULL");
  database.exec(`
    INSERT OR IGNORE INTO student_enrollments
      (id, institution_id, student_id, class_id, section_id, started_at, ended_at)
    SELECT students.id || ':initial', students.institution_id, students.id, students.class_id, students.section_id,
           COALESCE(CAST(strftime('%s', students.created_at) AS INTEGER) * 1000, 0), students.archived_at
    FROM students
    WHERE students.class_id IS NOT NULL AND students.section_id IS NOT NULL
      AND NOT EXISTS (SELECT 1 FROM student_enrollments WHERE student_enrollments.student_id = students.id)
  `);
  migrateClassOnlyGroups(database);
  const bedIndex = database.prepare("SELECT sql FROM sqlite_master WHERE type = 'index' AND name = 'students_room_bed_idx'").get();
  if (bedIndex && !/archived_at\s+IS\s+NULL/i.test(bedIndex.sql || "")) {
    database.exec("DROP INDEX students_room_bed_idx");
  }
  database.exec("CREATE UNIQUE INDEX IF NOT EXISTS students_room_bed_idx ON students(institution_id, room, bed_number) WHERE archived_at IS NULL AND bed_number IS NOT NULL");
  database.exec(`
    UPDATE students SET joining_date = date(created_at)
    WHERE joining_date IS NULL OR TRIM(joining_date) = '';
    UPDATE students
    SET monthly_fee_paise = CAST(ROUND(CAST(REPLACE(REPLACE(REPLACE(fee, '₹', ''), ',', ''), ' ', '') AS REAL) * 100) AS INTEGER)
    WHERE monthly_fee_paise = 0 AND TRIM(fee) != '';
  `);
  ensureColumn(database, "parent_records", "student_id", "TEXT REFERENCES students(id) ON DELETE SET NULL");
  database.exec("CREATE INDEX IF NOT EXISTS parent_records_student_idx ON parent_records(student_id)");
  database.exec(`
    CREATE TABLE IF NOT EXISTS institution_setup_tokens (
      token_hash TEXT PRIMARY KEY,
      user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      expires_at INTEGER NOT NULL,
      used_at TEXT,
      created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
    );
    CREATE INDEX IF NOT EXISTS institution_setup_tokens_expiry_idx ON institution_setup_tokens(expires_at);
    CREATE TABLE IF NOT EXISTS institution_pilot_readiness (
      institution_id TEXT NOT NULL REFERENCES institutions(id) ON DELETE CASCADE,
      gate_key TEXT NOT NULL,
      status TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'verified')),
      evidence_note TEXT NOT NULL DEFAULT '',
      updated_by TEXT REFERENCES users(id) ON DELETE SET NULL,
      updated_at INTEGER NOT NULL,
      PRIMARY KEY (institution_id, gate_key)
    );
    CREATE TABLE IF NOT EXISTS institution_pilot_readiness_events (
      id TEXT PRIMARY KEY,
      institution_id TEXT NOT NULL REFERENCES institutions(id) ON DELETE CASCADE,
      gate_key TEXT NOT NULL,
      previous_status TEXT CHECK (previous_status IS NULL OR previous_status IN ('pending', 'verified')),
      new_status TEXT NOT NULL CHECK (new_status IN ('pending', 'verified')),
      evidence_note TEXT NOT NULL,
      actor_id TEXT REFERENCES users(id) ON DELETE SET NULL,
      occurred_at INTEGER NOT NULL
    );
    CREATE INDEX IF NOT EXISTS institution_pilot_readiness_events_idx
      ON institution_pilot_readiness_events(institution_id, gate_key, occurred_at DESC);
  `);

  database.ready = Promise.resolve();
  database.transaction = async (callback) => {
    database.exec("BEGIN IMMEDIATE");
    try {
      const result = await callback(database);
      database.exec("COMMIT");
      return result;
    } catch (error) {
      database.exec("ROLLBACK");
      throw error;
    }
  };

  return database;
}

function ensureColumn(database, tableName, columnName, definition) {
  const columns = database.prepare(`PRAGMA table_info(${tableName})`).all();
  if (!columns.some((column) => column.name === columnName)) {
    database.exec(`ALTER TABLE ${tableName} ADD COLUMN ${columnName} ${definition}`);
  }
}

function migrateClassOnlyGroups(database) {
  const timestamp = Date.now();
  database.exec("BEGIN IMMEDIATE");
  try {
    database.exec(`
      UPDATE students
      SET class_id = (SELECT sections.class_id FROM sections WHERE sections.id = students.section_id)
      WHERE class_id IS NULL AND section_id IS NOT NULL
        AND EXISTS (SELECT 1 FROM sections WHERE sections.id = students.section_id);
    `);
    const classes = database.prepare("SELECT id, institution_id FROM classes").all();
    const getGroup = database.prepare(`
      SELECT id, name FROM sections WHERE class_id = ? AND institution_id = ? AND is_class_group = 1
    `);
    const insertGroup = database.prepare(`
      INSERT INTO sections (id, institution_id, class_id, name, is_class_group)
      VALUES (?, ?, ?, ?, 1)
    `);
    const sectionNameConflict = database.prepare(`
      SELECT id FROM sections
      WHERE class_id = ? AND institution_id = ? AND name = ? AND id != ?
      LIMIT 1
    `);
    const getGeneralName = (classId, institutionId, groupId) => {
      let candidate = "General";
      let suffix = 2;
      while (sectionNameConflict.get(classId, institutionId, candidate, groupId)) {
        candidate = `General (Default ${suffix})`;
        suffix += 1;
      }
      return candidate;
    };
    const renameGroup = database.prepare("UPDATE sections SET name = ? WHERE id = ?");
    const moveStudent = database.prepare("UPDATE students SET section_id = ? WHERE id = ?");
    const activeEnrollment = database.prepare(`
      SELECT id, started_at FROM student_enrollments WHERE student_id = ? AND ended_at IS NULL
    `);
    const endEnrollment = database.prepare("UPDATE student_enrollments SET ended_at = ? WHERE id = ?");
    const addEnrollment = database.prepare(`
      INSERT INTO student_enrollments (id, institution_id, student_id, class_id, section_id, started_at)
      VALUES (?, ?, ?, ?, ?, ?)
    `);
    const classTeacher = database.prepare(`
      SELECT teacher_id FROM class_class_teachers WHERE class_id = ? AND institution_id = ?
    `);
    const legacyClassTeachers = database.prepare(`
      SELECT DISTINCT section_class_teachers.teacher_id
      FROM section_class_teachers
      JOIN sections ON sections.id = section_class_teachers.section_id
        AND sections.institution_id = section_class_teachers.institution_id
      WHERE sections.class_id = ? AND sections.institution_id = ?
        AND sections.is_class_group = 0 AND sections.archived_at IS NOT NULL
    `);
    const setClassTeacher = database.prepare(`
      INSERT INTO class_class_teachers (class_id, institution_id, teacher_id)
      VALUES (?, ?, ?)
      ON CONFLICT(class_id) DO NOTHING
    `);
    const setGroupTeacher = database.prepare(`
      INSERT INTO section_class_teachers (section_id, institution_id, teacher_id)
      VALUES (?, ?, ?)
      ON CONFLICT(section_id) DO UPDATE SET teacher_id = excluded.teacher_id, assigned_at = CURRENT_TIMESTAMP
    `);
    const legacySubjectTeachers = database.prepare(`
      SELECT MIN(section_subject_teachers.subject) AS subject, section_subject_teachers.subject_key,
             MIN(section_subject_teachers.teacher_id) AS teacher_id
      FROM section_subject_teachers
      JOIN sections ON sections.id = section_subject_teachers.section_id
        AND sections.institution_id = section_subject_teachers.institution_id
      WHERE sections.class_id = ? AND sections.institution_id = ?
        AND sections.is_class_group = 0 AND sections.archived_at IS NOT NULL
      GROUP BY section_subject_teachers.subject_key
      HAVING COUNT(DISTINCT section_subject_teachers.teacher_id) = 1
    `);
    const setGroupSubjectTeacher = database.prepare(`
      INSERT INTO section_subject_teachers
        (id, institution_id, section_id, teacher_id, subject, subject_key)
      VALUES (?, ?, ?, ?, ?, ?)
      ON CONFLICT(section_id, subject_key) DO NOTHING
    `);
    for (const schoolClass of classes) {
      let group = getGroup.get(schoolClass.id, schoolClass.institution_id);
      if (!group) {
        const groupId = randomUUID();
        const groupName = getGeneralName(schoolClass.id, schoolClass.institution_id, groupId);
        insertGroup.run(groupId, schoolClass.institution_id, schoolClass.id, groupName);
        group = { id: groupId, name: groupName };
      } else if (group.name.startsWith("__class_group__")) {
        renameGroup.run(getGeneralName(schoolClass.id, schoolClass.institution_id, group.id), group.id);
      }
      const students = database.prepare(`
        SELECT id, section_id, created_at FROM students
        WHERE institution_id = ? AND class_id = ? AND archived_at IS NULL
          AND (section_id IS NULL OR NOT EXISTS (
            SELECT 1 FROM sections
            WHERE sections.id = students.section_id
              AND sections.institution_id = students.institution_id
              AND sections.class_id = students.class_id
              AND sections.archived_at IS NULL
          ))
      `).all(schoolClass.institution_id, schoolClass.id);
      for (const student of students) {
        const enrollment = activeEnrollment.get(student.id);
        let startedAt = Number.isFinite(Date.parse(student.created_at))
          ? Date.parse(student.created_at)
          : timestamp;
        if (enrollment) {
          startedAt = Math.max(timestamp, Number(enrollment.started_at) + 1);
          endEnrollment.run(startedAt, enrollment.id);
        }
        moveStudent.run(group.id, student.id);
        addEnrollment.run(randomUUID(), schoolClass.institution_id, student.id, schoolClass.id, group.id, startedAt);
      }
      const assignedTeacher = classTeacher.get(schoolClass.id, schoolClass.institution_id);
      const previousTeachers = legacyClassTeachers.all(schoolClass.id, schoolClass.institution_id);
      const teacherId = assignedTeacher?.teacher_id
        || (previousTeachers.length === 1 ? previousTeachers[0].teacher_id : null);
      if (teacherId) {
        setGroupTeacher.run(group.id, schoolClass.institution_id, teacherId);
        if (!assignedTeacher) setClassTeacher.run(schoolClass.id, schoolClass.institution_id, teacherId);
      }
      for (const assignment of legacySubjectTeachers.all(schoolClass.id, schoolClass.institution_id)) {
        setGroupSubjectTeacher.run(randomUUID(), schoolClass.institution_id, group.id,
          assignment.teacher_id, assignment.subject, assignment.subject_key);
      }
    }
    database.exec("COMMIT");
  } catch (error) {
    database.exec("ROLLBACK");
    throw error;
  }
}
