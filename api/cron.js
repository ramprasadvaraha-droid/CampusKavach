import { getVercelBackend } from "../lib/vercel-backend.mjs";

export default async function handler(request, response) {
  if (request.method !== "GET") {
    response.writeHead(405, { Allow: "GET", "Cache-Control": "no-store" });
    response.end();
    return;
  }
  const cronSecret = process.env.CRON_SECRET;
  if (!cronSecret || request.headers.authorization !== `Bearer ${cronSecret}`) {
    response.writeHead(401, { "Cache-Control": "no-store" });
    response.end("Unauthorized");
    return;
  }
  try {
    const backend = await getVercelBackend();
    const result = await backend.runScheduledJobs();
    response.writeHead(200, { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" });
    response.end(JSON.stringify({
      ran: true,
      remindersSent: result.remindersSent,
      remindersFailed: result.remindersFailed,
      locationEventsDeleted: result.locationEventsDeleted
    }));
  } catch (error) {
    console.error("Scheduled backend run failed:", error.message);
    response.writeHead(500, { "Content-Type": "application/json; charset=utf-8", "Cache-Control": "no-store" });
    response.end(JSON.stringify({ error: "Scheduled backend run failed." }));
  }
}