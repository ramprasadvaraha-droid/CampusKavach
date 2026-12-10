import { createCipheriv, createDecipheriv, createHmac, createSign, randomBytes } from "node:crypto";

const TOKEN_URL = "https://oauth2.googleapis.com/token";
const FCM_SCOPE = "https://www.googleapis.com/auth/firebase.messaging";
const FCM_ENDPOINT = "https://fcm.googleapis.com/v1/projects";

function parseJsonSetting(value, label, issues) {
  if (!String(value || "").trim()) return null;
  try {
    return JSON.parse(value);
  } catch {
    issues.push(`${label} must contain valid JSON.`);
    return null;
  }
}

export function getFirebasePushConfig(environment = process.env) {
  const issues = [];
  const firebaseConfig = parseJsonSetting(environment.FIREBASE_WEB_CONFIG, "FIREBASE_WEB_CONFIG", issues);
  const serviceAccount = parseJsonSetting(environment.FIREBASE_SERVICE_ACCOUNT_JSON, "FIREBASE_SERVICE_ACCOUNT_JSON", issues);
  const projectId = String(environment.FIREBASE_PROJECT_ID || serviceAccount?.project_id || "").trim();
  const vapidKey = String(environment.FIREBASE_VAPID_KEY || "").trim();
  const webReady = Boolean(
    firebaseConfig && typeof firebaseConfig === "object"
      && firebaseConfig.apiKey && firebaseConfig.projectId
      && firebaseConfig.messagingSenderId && firebaseConfig.appId
      && vapidKey
  );
  const serverReady = Boolean(
    serviceAccount && typeof serviceAccount === "object"
      && serviceAccount.client_email && serviceAccount.private_key && projectId
  );
  const enabled = String(environment.FIREBASE_PUSH_ENABLED || "").toLowerCase() === "true";
  if (!webReady) issues.push("Firebase web configuration and VAPID key are required.");
  if (!serverReady) issues.push("Firebase service-account credentials and project ID are required.");
  if (!enabled) issues.push("FIREBASE_PUSH_ENABLED must be true after the school's notification policy is approved.");
  return {
    configured: webReady && serverReady && enabled && issues.length === 0,
    enabled,
    firebaseConfig: webReady ? firebaseConfig : null,
    vapidKey: webReady ? vapidKey : null,
    projectId,
    serviceAccount: serverReady ? serviceAccount : null,
    issues
  };
}

export function fingerprintPushToken(token, key) {
  return createHmac("sha256", key).update(token).digest("hex");
}

export function encryptPushToken(token, key) {
  const iv = randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", key, iv);
  const ciphertext = Buffer.concat([cipher.update(token, "utf8"), cipher.final()]);
  return [iv, cipher.getAuthTag(), ciphertext].map((part) => part.toString("base64url")).join(".");
}

export function decryptPushToken(value, key) {
  const parts = String(value).split(".");
  if (parts.length !== 3) throw new Error("Stored push token has an invalid encrypted format.");
  const [iv, authTag, ciphertext] = parts.map((part) => Buffer.from(part, "base64url"));
  const decipher = createDecipheriv("aes-256-gcm", key, iv);
  decipher.setAuthTag(authTag);
  return Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString("utf8");
}

export function createFirebasePushSender({ environment = process.env, fetcher = globalThis.fetch } = {}) {
  let cachedAccessToken = "";
  let accessTokenExpiresAt = 0;
  return async ({ token, title, body, url = "/", data = {} }) => {
    const config = getFirebasePushConfig(environment);
    if (!config.configured) throw new Error(`Firebase push is unavailable: ${config.issues.join(" ")}`);
    const now = Math.floor(Date.now() / 1000);
    if (!cachedAccessToken || accessTokenExpiresAt <= now + 60) {
      const unsigned = [
        Buffer.from(JSON.stringify({ alg: "RS256", typ: "JWT" })).toString("base64url"),
        Buffer.from(JSON.stringify({
          iss: config.serviceAccount.client_email,
          scope: FCM_SCOPE,
          aud: TOKEN_URL,
          iat: now,
          exp: now + 3600
        })).toString("base64url")
      ].join(".");
      const signer = createSign("RSA-SHA256");
      signer.update(unsigned);
      signer.end();
      const assertion = `${unsigned}.${signer.sign(config.serviceAccount.private_key).toString("base64url")}`;
      const tokenResponse = await fetcher(TOKEN_URL, {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        signal: AbortSignal.timeout(15_000),
        body: new URLSearchParams({
          grant_type: "urn:ietf:params:oauth:grant-type:jwt-bearer",
          assertion
        })
      });
      const tokenResult = await tokenResponse.json().catch(() => ({}));
      if (!tokenResponse.ok || typeof tokenResult.access_token !== "string") {
        throw new Error(tokenResult.error_description || tokenResult.error || `Google OAuth request failed (${tokenResponse.status}).`);
      }
      cachedAccessToken = tokenResult.access_token;
      accessTokenExpiresAt = now + Number(tokenResult.expires_in || 3600);
    }

    const response = await fetcher(`${FCM_ENDPOINT}/${encodeURIComponent(config.projectId)}/messages:send`, {
      method: "POST",
      headers: {
        Authorization: `Bearer ${cachedAccessToken}`,
        "Content-Type": "application/json"
      },
      signal: AbortSignal.timeout(15_000),
      body: JSON.stringify({
        message: {
          token,
          notification: { title, body },
          data: Object.fromEntries(Object.entries({ ...data, url }).map(([key, value]) => [key, String(value)]))
        }
      })
    });
    const result = await response.json().catch(() => ({}));
    if (!response.ok) {
      const errorMessage = result.error?.message || `Firebase Cloud Messaging request failed (${response.status}).`;
      const error = new Error(errorMessage);
      error.status = response.status;
      error.unregistered = /UNREGISTERED|registration-token-not-registered/i.test(errorMessage);
      throw error;
    }
    return result;
  };
}
