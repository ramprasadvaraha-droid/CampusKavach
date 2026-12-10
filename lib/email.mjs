import nodemailer from "nodemailer";

export function isSmtpConfigured(environment = process.env) {
  const hasHostAndFrom = Boolean(String(environment.SMTP_HOST || "").trim() && String(environment.SMTP_FROM || "").trim());
  const hasUsername = Boolean(String(environment.SMTP_USER || "").trim());
  const hasPassword = Boolean(String(environment.SMTP_PASSWORD || ""));
  return hasHostAndFrom && hasUsername === hasPassword;
}

function getSmtpConfig(environment) {
  const host = String(environment.SMTP_HOST || "").trim();
  const from = String(environment.SMTP_FROM || "").trim();
  const port = Number(environment.SMTP_PORT || 587);
  const username = String(environment.SMTP_USER || "");
  const password = String(environment.SMTP_PASSWORD || "");

  if (!host || !from) throw new Error("SMTP_HOST and SMTP_FROM must be configured.");
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error("SMTP_PORT must be a valid port.");
  if (Boolean(username) !== Boolean(password)) throw new Error("SMTP_USER and SMTP_PASSWORD must both be configured.");

  const secure = environment.SMTP_SECURE === undefined
    ? port === 465
    : String(environment.SMTP_SECURE).toLowerCase() === "true";
  const config = { host, port, secure, requireTLS: !secure };
  if (username && password) config.auth = { user: username, pass: password };
  return { config, from };
}

function escapeHtml(value) {
  return String(value).replace(/[&<>"']/g, (character) => ({
    "&": "&amp;",
    "<": "&lt;",
    ">": "&gt;",
    '"': "&quot;",
    "'": "&#39;"
  })[character]);
}

export async function sendInstitutionSetupEmail({ to, institutionName, setupUrl }, environment = process.env) {
  const { config, from } = getSmtpConfig(environment);
  const transport = nodemailer.createTransport(config);
  const safeName = escapeHtml(institutionName);
  const safeUrl = escapeHtml(setupUrl);

  await transport.sendMail({
    from,
    to,
    subject: "Set or reset your CampusKavach password",
    text: `Set or reset the password for ${institutionName} on CampusKavach using this one-time link. It expires in 24 hours:\n\n${setupUrl}\n\nIf you did not expect this email, you can ignore it.`,
    html: `<p>Set or reset the password for <strong>${safeName}</strong> on CampusKavach using this one-time link. It expires in 24 hours.</p><p><a href="${safeUrl}">Set or reset password</a></p><p>If you did not expect this email, you can ignore it.</p>`
  });
}
