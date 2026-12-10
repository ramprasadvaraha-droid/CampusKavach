const pushButton = document.querySelector("[data-push-opt-in]");
const pushStatus = document.querySelector("[data-push-status]");
const firebaseVersion = "10.13.2";
let pushState;

async function loadPushState() {
  const response = await fetch("/api/push/config", { credentials: "same-origin" });
  if (!response.ok) throw new Error("Push notification settings could not be loaded.");
  const config = await response.json();
  if (!config.configured) {
    pushStatus.textContent = "Firebase push is not configured for this school yet.";
    pushButton.disabled = true;
    return null;
  }
  if (!("serviceWorker" in navigator) || !("Notification" in window)) {
    pushStatus.textContent = "This browser does not support push notifications.";
    pushButton.disabled = true;
    return null;
  }
  const [{ initializeApp, getApps }, { getMessaging, getToken, deleteToken, onMessage }] = await Promise.all([
    import(`https://www.gstatic.com/firebasejs/${firebaseVersion}/firebase-app.js`),
    import(`https://www.gstatic.com/firebasejs/${firebaseVersion}/firebase-messaging.js`)
  ]);
  const app = getApps().find((item) => item.name === "campuskavach") || initializeApp(config.firebaseConfig, "campuskavach");
  const registration = await navigator.serviceWorker.register("/firebase-messaging-sw.js");
  const messaging = getMessaging(app);
  onMessage(messaging, (payload) => {
    const title = payload.notification?.title || "CampusKavach";
    const body = payload.notification?.body || "You have a new school update.";
    new Notification(title, { body });
  });
  return { config, messaging, getToken, deleteToken, registration };
}

async function registerCurrentToken(state) {
  if (Notification.permission !== "granted") return "";
  const token = await state.getToken(state.messaging, {
    vapidKey: state.config.vapidKey,
    serviceWorkerRegistration: state.registration
  });
  if (!token) throw new Error("Firebase did not return a messaging token.");
  const response = await fetch("/api/push/register", {
    method: "POST",
    credentials: "same-origin",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ token })
  });
  const result = await response.json();
  if (!response.ok) throw new Error(result.error || "Push notifications could not be enabled.");
  return token;
}

async function initializePushControls() {
  if (!pushButton || !pushStatus) return;
  try {
    pushState = await loadPushState();
    if (!pushState) return;
    if (Notification.permission === "granted") {
      await registerCurrentToken(pushState);
      pushButton.textContent = "Disable push notifications";
      pushStatus.textContent = "Push notifications are enabled for this browser.";
    } else {
      pushButton.textContent = "Enable push notifications";
      pushStatus.textContent = "Push notifications are off until you opt in.";
    }
    pushButton.disabled = false;
  } catch (error) {
    pushStatus.textContent = error.message || "Push notifications could not be initialized.";
    pushButton.disabled = true;
  }
}

pushButton?.addEventListener("click", async () => {
  if (!pushState) return;
  pushButton.disabled = true;
  try {
    if (Notification.permission === "granted") {
      const token = await pushState.getToken(pushState.messaging, {
        vapidKey: pushState.config.vapidKey,
        serviceWorkerRegistration: pushState.registration
      });
      if (token) {
        const response = await fetch("/api/push/unregister", {
          method: "POST",
          credentials: "same-origin",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ token })
        });
        const result = await response.json();
        if (!response.ok) throw new Error(result.error || "Push notifications could not be disabled.");
      }
      await pushState.deleteToken(pushState.messaging);
      pushButton.textContent = "Enable push notifications";
      pushStatus.textContent = "Push notifications are disabled for this browser.";
      return;
    }
    const permission = await Notification.requestPermission();
    if (permission !== "granted") {
      pushStatus.textContent = permission === "denied"
        ? "Push permission was denied in browser settings."
        : "Push notifications were not enabled.";
      return;
    }
    await registerCurrentToken(pushState);
    pushButton.textContent = "Disable push notifications";
    pushStatus.textContent = "Push notifications are enabled for this browser.";
  } catch (error) {
    pushStatus.textContent = error.message || "Push notification settings could not be changed.";
  } finally {
    pushButton.disabled = false;
  }
});

void initializePushControls();
