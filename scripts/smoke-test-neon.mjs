import { createBackendServer } from "../server.mjs";

const server = createBackendServer({ runBackgroundJobs: false });

try {
  await server.ready;
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const origin = `http://127.0.0.1:${server.address().port}`;
  const [health, session, payments] = await Promise.all([
    fetch(`${origin}/api/health`),
    fetch(`${origin}/api/auth/me`, { headers: { Cookie: `ck_session=${"A".repeat(43)}` } }),
    fetch(`${origin}/api/institution/payments`, { headers: { Cookie: `ck_session=${"A".repeat(43)}` } })
  ]);
  const result = {
    neonConnected: health.status === 200,
    healthStatus: health.status,
    databaseBackedSessionCheck: session.status,
    protectedPaymentRoute: payments.status
  };
  console.log(JSON.stringify(result));
  if (health.status !== 200 || session.status !== 401 || payments.status !== 401) process.exitCode = 1;
} catch (error) {
  console.error(JSON.stringify({ connected: false, errorCode: error.code || "UNKNOWN" }));
  process.exitCode = 1;
} finally {
  if (server.listening) await new Promise((resolve) => server.close(resolve));
  await server.closeDatabase();
}