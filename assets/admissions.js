const statusLabels = {
  submitted: "Submitted",
  under_review: "In review",
  offered: "Offered",
  waitlisted: "Waitlisted",
  declined: "Declined",
  accepted: "Accepted",
  enrolled: "Enrolled",
  withdrawn: "Withdrawn"
};
const transitions = {
  submitted: ["under_review", "waitlisted", "declined", "withdrawn"],
  under_review: ["offered", "waitlisted", "declined", "withdrawn"],
  offered: ["accepted", "waitlisted", "declined", "withdrawn"],
  waitlisted: ["offered", "declined", "withdrawn"],
  declined: [],
  accepted: ["withdrawn"],
  enrolled: [],
  withdrawn: []
};

const $ = (selector) => document.querySelector(selector);
const applicationList = $("#application-list");
const listMessage = $("#list-message");
const statusFilter = $("#status-filter");
const newApplicationPanel = $("#new-application-panel");
const newApplicationForm = $("#new-application-form");
const newApplicationMessage = $("#new-application-message");
const enrollPanel = $("#enroll-panel");
const enrollForm = $("#enroll-form");
const enrollMessage = $("#enroll-message");
let applications = [];
let institution;
let classes = [];
let enrollingApplication;

function updateEnrollmentSections(selectedSectionId = "") {
  const classSelect = $("#enroll-class");
  const sectionSelect = $("#enroll-section");
  const schoolClass = classes.find((item) => item.id === classSelect.value);
  sectionSelect.replaceChildren(new Option("Choose a section", ""));
  for (const section of schoolClass?.sections || []) {
    sectionSelect.append(new Option(section.name, section.id));
  }
  sectionSelect.value = (schoolClass?.sections || []).some((section) => section.id === selectedSectionId)
    ? selectedSectionId
    : schoolClass?.defaultSectionId || "";
  sectionSelect.disabled = !(schoolClass?.sections.length);
}

function node(tag, className, text) {
  const element = document.createElement(tag);
  if (className) element.className = className;
  if (text !== undefined) element.textContent = text;
  return element;
}

function setMessage(element, text, isError = false) {
  element.textContent = text;
  element.classList.toggle("error", isError);
}

async function request(path, options = {}) {
  const response = await fetch(path, {
    credentials: "same-origin",
    ...options,
    headers: {
      ...(options.body ? { "Content-Type": "application/json" } : {}),
      ...options.headers
    }
  });
  let result = {};
  try {
    result = await response.json();
  } catch {
    if (response.ok) throw new Error("The server returned an unreadable response.");
  }
  if (!response.ok) throw new Error(result.error || "The request could not be completed.");
  return result;
}

function formatDate(timestamp) {
  if (!timestamp) return "";
  return new Intl.DateTimeFormat(undefined, { dateStyle: "medium" }).format(new Date(timestamp));
}

function updateCounts() {
  for (const status of Object.keys(statusLabels)) {
    const count = applications.filter((application) => application.status === status).length;
    const target = document.querySelector(`[data-count="${status}"]`);
    if (target) target.textContent = String(count);
  }
}

function addDetail(container, label, value) {
  if (!value) return;
  container.append(node("span", "", `${label}: ${value}`));
}

function buildApplicationCard(application) {
  const card = node("article", "application-card");
  const header = node("div", "card-head");
  const identity = node("div");
  identity.append(
    node("p", "reference", `${application.referenceNumber} · ${application.academicYear}`),
    node("h3", "student-name", application.studentName)
  );
  const badge = node("span", `status ${application.status}`, statusLabels[application.status] || application.status);
  header.append(identity, badge);
  card.append(header);

  const details = node("div", "card-meta");
  addDetail(details, "Applying for", application.requestedClass);
  addDetail(details, "Guardian", application.guardianName);
  addDetail(details, "Mobile", application.guardianMobile);
  addDetail(details, "Email", application.guardianEmail);
  addDetail(details, "Previous school", application.previousSchool);
  addDetail(details, "Received", formatDate(application.createdAt));
  addDetail(details, "Source", application.applicationSource === "public" ? "Family link" : "Staff entry");
  card.append(details);

  if (application.applicationNote) card.append(node("p", "card-note", application.applicationNote));
  if (application.reviewNote) card.append(node("p", "card-note", `Review note: ${application.reviewNote}`));

  const controls = node("form", "review-controls");
  const statusLabel = node("label", "", "Application status");
  const statusSelect = node("select");
  statusSelect.name = "status";
  const statusOptions = [application.status, ...(transitions[application.status] || [])];
  for (const status of statusOptions) {
    const option = node("option", "", statusLabels[status] || status);
    option.value = status;
    option.selected = status === application.status;
    statusSelect.append(option);
  }
  statusLabel.append(statusSelect);

  const noteLabel = node("label", "", "Staff note");
  const noteInput = node("input");
  noteInput.name = "reviewNote";
  noteInput.maxLength = 1000;
  noteInput.value = application.reviewNote || "";
  noteInput.placeholder = "Record decision or follow-up";
  noteLabel.append(noteInput);

  const saveButton = node("button", "button", "Save review");
  saveButton.type = "submit";
  controls.append(statusLabel, noteLabel, saveButton);
  controls.addEventListener("submit", async (event) => {
    event.preventDefault();
    saveButton.disabled = true;
    setMessage(listMessage, "");
    try {
      await request(`/api/institution/admissions/${application.id}`, {
        method: "PATCH",
        body: JSON.stringify({ status: statusSelect.value, reviewNote: noteInput.value })
      });
      await loadApplications();
      setMessage(listMessage, "Application review updated.");
    } catch (error) {
      setMessage(listMessage, error.message, true);
    } finally {
      saveButton.disabled = false;
    }
  });
  card.append(controls);

  if (application.status === "accepted") {
    const enrollmentAction = node("div", "form-actions");
    const button = node("button", "button primary", "Enroll student");
    button.type = "button";
    button.addEventListener("click", () => openEnrollment(application));
    enrollmentAction.append(button);
    card.append(enrollmentAction);
  } else if (application.status === "enrolled") {
    const completion = node("p", "hint", "Enrollment complete. ");
    const rosterLink = node("a", "", "View student roster");
    rosterLink.href = "/institution-students.html";
    completion.append(rosterLink);
    card.append(completion);
  }
  return card;
}

function renderApplications() {
  const selectedStatus = statusFilter.value;
  const visibleApplications = selectedStatus === "all"
    ? applications
    : applications.filter((application) => application.status === selectedStatus);
  applicationList.replaceChildren();
  if (!visibleApplications.length) {
    applicationList.append(node("div", "empty", selectedStatus === "all"
      ? "No applications have been received yet."
      : `No ${statusLabels[selectedStatus]?.toLowerCase() || selectedStatus} applications.`));
    return;
  }
  for (const application of visibleApplications) applicationList.append(buildApplicationCard(application));
}

async function loadApplications() {
  const result = await request("/api/institution/admissions");
  institution = result;
  applications = result.applications;
  $("#institution-name").textContent = result.institutionName;
  $("#academic-year").value = result.academicYear;
  const publicLink = new URL("/apply.html", window.location.origin);
  publicLink.searchParams.set("institutionId", result.institutionId);
  $("#public-application-link").value = publicLink.href;
  $("#monthly-fee-field").hidden = !result.features.feeManagement;
  updateCounts();
  renderApplications();
}

async function openEnrollment(application) {
  enrollingApplication = application;
  setMessage(enrollMessage, "");
  $("#enroll-context").textContent = `${application.studentName} · ${application.referenceNumber} · requested ${application.requestedClass}`;
  $("#enroll-student-id").value = "";
  $("#joining-date").value = new Date().toISOString().slice(0, 10);
  $("#monthly-fee").value = "0";
  enrollPanel.hidden = false;
  enrollPanel.scrollIntoView({ behavior: "smooth", block: "start" });
  try {
    const result = await request("/api/institution/classes");
    classes = result.classes;
    const classSelect = $("#enroll-class");
    classSelect.replaceChildren();
    classSelect.append(new Option("Choose a class", ""));
    for (const schoolClass of classes) classSelect.append(new Option(schoolClass.name, schoolClass.id));
    const matchingClass = classes.find((schoolClass) => schoolClass.name.toLowerCase() === application.requestedClass.toLowerCase());
    if (matchingClass) classSelect.value = matchingClass.id;
    classSelect.value = matchingClass?.id || "";
    updateEnrollmentSections();
    $("#class-setup-hint").textContent = classes.length
      ? "Choose the class for this student and confirm the placement with the family before saving."
      : "Set up classes in Campus operations before enrolling this applicant.";
    if (!classes.length) {
      const link = node("a", "", "Open Campus operations");
      link.href = "/institution-school.html";
      $("#class-setup-hint").append(" ", link);
    }
  } catch (error) {
    setMessage(enrollMessage, error.message, true);
  }
}

$("#toggle-application-form").addEventListener("click", () => {
  newApplicationPanel.hidden = !newApplicationPanel.hidden;
  if (!newApplicationPanel.hidden) {
    newApplicationPanel.scrollIntoView({ behavior: "smooth", block: "start" });
    $("#student-name").focus();
  }
});

$("#cancel-new-application").addEventListener("click", () => {
  newApplicationPanel.hidden = true;
  newApplicationForm.reset();
  if (institution) $("#academic-year").value = institution.academicYear;
  setMessage(newApplicationMessage, "");
});

newApplicationForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  const submitButton = newApplicationForm.querySelector('[type="submit"]');
  submitButton.disabled = true;
  setMessage(newApplicationMessage, "");
  const application = Object.fromEntries(new FormData(newApplicationForm));
  try {
    await request("/api/institution/admissions", {
      method: "POST",
      body: JSON.stringify(application)
    });
    newApplicationForm.reset();
    if (institution) $("#academic-year").value = institution.academicYear;
    setMessage(newApplicationMessage, "Application recorded in the admissions register.");
    await loadApplications();
  } catch (error) {
    setMessage(newApplicationMessage, error.message, true);
  } finally {
    submitButton.disabled = false;
  }
});

$("#copy-application-link").addEventListener("click", async () => {
  try {
    await navigator.clipboard.writeText($("#public-application-link").value);
    setMessage(listMessage, "Public application link copied.");
  } catch {
    $("#public-application-link").select();
    setMessage(listMessage, "Select and copy the application link.");
  }
});

statusFilter.addEventListener("change", renderApplications);
$("#cancel-enrollment").addEventListener("click", () => {
  enrollPanel.hidden = true;
  enrollingApplication = null;
  enrollForm.reset();
  setMessage(enrollMessage, "");
});

enrollForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  if (!enrollingApplication) return;
  const submitButton = enrollForm.querySelector('[type="submit"]');
  submitButton.disabled = true;
  setMessage(enrollMessage, "");
  const enrollment = Object.fromEntries(new FormData(enrollForm));
  const schoolClass = classes.find((item) => item.id === enrollment.classId);
  if (!schoolClass?.sections.some((section) => section.id === enrollment.sectionId)) {
    setMessage(enrollMessage, "Choose a class and section that are ready for student enrollment.", true);
    submitButton.disabled = false;
    return;
  }
  try {
    await request(`/api/institution/admissions/${enrollingApplication.id}/enroll`, {
      method: "POST",
      body: JSON.stringify(enrollment)
    });

    $("#enroll-class").addEventListener("change", () => updateEnrollmentSections());
    enrollPanel.hidden = true;
    enrollingApplication = null;
    await loadApplications();
    setMessage(listMessage, "Student enrolled and added to the class roster.");
  } catch (error) {
    setMessage(enrollMessage, error.message, true);
  } finally {
    submitButton.disabled = false;
  }
});

loadApplications().catch((error) => {
  applicationList.replaceChildren(node("div", "empty", error.message));
});
