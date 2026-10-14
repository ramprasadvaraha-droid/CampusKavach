import { getVercelBackend } from "../lib/vercel-backend.mjs";

export default async function handler(request, response) {
  const backend = await getVercelBackend();
  const completed = new Promise((resolve) => {
    response.once("finish", resolve);
    response.once("close", resolve);
  });
  backend.emit("request", request, response);
  await completed;
}