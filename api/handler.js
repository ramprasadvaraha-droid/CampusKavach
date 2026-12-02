import { getVercelBackend } from "../lib/vercel-backend.mjs";

export default async function handler(request, response) {
  const url = new URL(request.url || "/", "http://localhost");
  const routePath = url.searchParams.get("__campuskavach_path");
  if (!routePath || !/^[A-Za-z0-9/_-]+$/.test(routePath)) {
    response.writeHead(404, { "Cache-Control": "no-store" });
    response.end();
    return;
  }

  url.searchParams.delete("__campuskavach_path");
  request.url = `/api/${routePath}${url.search}`;

  const backend = await getVercelBackend();
  const completed = new Promise((resolve) => {
    response.once("finish", resolve);
    response.once("close", resolve);
  });
  backend.emit("request", request, response);
  await completed;
}