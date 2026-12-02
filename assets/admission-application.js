const form = document.querySelector("#admission-application-form");
const message = document.querySelector("#application-message");
const unavailable = document.querySelector("#application-unavailable");
const confirmation = document.querySelector("#application-confirmation");
const institutionId = new URLSearchParams(window.location.search).get("institutionId") || "";

function showUnavailable() {
  form.hidden = true;
  unavailable.hidden = false;
  document.querySelector("#institution-name").textContent = "";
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

function setMessage(text, isError = false) {
  message.textContent = text;
  message.classList.toggle("error", isError);
}

async function loadInstitution() {
  if (!/^[\da-f-]{36}$/i.test(institutionId)) {
    showUnavailable();
    return;
  }
  try {
    const result = await request(`/api/public/admissions/${institutionId}`);
    document.querySelector("#institution-name").textContent = result.institutionName;
    document.querySelector("#academic-year").value = result.academicYear;
  } catch {
    showUnavailable();
  }
}

form.addEventListener("submit", async (event) => {
  event.preventDefault();
  if (!/^[\da-f-]{36}$/i.test(institutionId)) {
    showUnavailable();
    return;
  }
  const submitButton = form.querySelector('[type="submit"]');
  submitButton.disabled = true;
  setMessage("");
  try {
    const application = Object.fromEntries(new FormData(form));
    const result = await request(`/api/public/admissions/${institutionId}`, {
      method: "POST",
      body: JSON.stringify(application)
    });
    form.hidden = true;
    document.querySelector("#application-reference").textContent = result.application.referenceNumber;
    confirmation.hidden = false;
  } catch (error) {
    setMessage(error.message, true);
  } finally {
    submitButton.disabled = false;
  }
});

loadInstitution();
