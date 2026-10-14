import { createBackendServer } from "../server.mjs";

let backendPromise;

export async function getVercelBackend() {
  if (!backendPromise) {
    backendPromise = Promise.resolve(createBackendServer({ runBackgroundJobs: false }));
  }
  const backend = await backendPromise;
  await backend.ready;
  return backend;
}