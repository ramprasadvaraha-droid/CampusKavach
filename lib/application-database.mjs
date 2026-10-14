import { createDatabase } from "./database.mjs";
import { createNeonDatabase } from "./neon-database.mjs";

export function createApplicationDatabase(databasePath) {
  if (process.env.VERCEL && !process.env.DATABASE_URL) {
    throw new Error("DATABASE_URL is required on Vercel; SQLite storage is ephemeral there.");
  }
  return process.env.DATABASE_URL
    ? createNeonDatabase()
    : createDatabase(databasePath);
}