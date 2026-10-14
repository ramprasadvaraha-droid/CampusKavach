import { stdin, stdout } from "node:process";
import { randomUUID } from "node:crypto";
import { createApplicationDatabase } from "../lib/application-database.mjs";
import { assertPassword, hashPassword, isValidEmail, normalizeEmail } from "../lib/security.mjs";

function readHidden(prompt) {
  if (!stdin.isTTY || typeof stdin.setRawMode !== "function") {
    throw new Error("Run this command in an interactive terminal, or set OWNER_PASSWORD in the environment.");
  }

  return new Promise((resolve, reject) => {
    let value = "";
    const finish = (error) => {
      stdin.removeListener("data", onData);
      stdin.setRawMode(false);
      stdin.pause();
      stdout.write("\r\n");
      if (error) reject(error);
      else resolve(value);
    };
    const onData = (chunk) => {
      for (const character of chunk.toString("utf8")) {
        if (character === "\u0003") return finish(new Error("Cancelled."));
        if (character === "\r" || character === "\n") return finish();
        if (character === "\u007f" || character === "\b") {
          if (value.length) {
            value = value.slice(0, -1);
            stdout.write("\b \b");
          }
          continue;
        }
        if (character >= " ") {
          value += character;
          stdout.write("*");
        }
      }
    };

    stdout.write(prompt);
    stdin.setRawMode(true);
    stdin.resume();
    stdin.on("data", onData);
  });
}

async function main() {
  const email = normalizeEmail(process.argv[2] || "");
  if (!isValidEmail(email)) throw new Error("Usage: npm run bootstrap:owner -- owner@example.com");
  const password = process.env.OWNER_PASSWORD || await readHidden("Create owner password (8+ characters, uppercase, number, special character): ");
  assertPassword(password);

  const database = createApplicationDatabase();
  try {
    await database.ready;
    const exists = await database.prepare("SELECT 1 FROM users WHERE role = 'owner' LIMIT 1").get();
    if (exists) throw new Error("An owner account already exists. Use the owner account to provision additional access.");
    const passwordHash = await hashPassword(password);
    await database.prepare(`
      INSERT INTO users (id, email, password_hash, role, institution_id)
      VALUES (?, ?, ?, 'owner', NULL)
    `).run(randomUUID(), email, passwordHash);
    console.log(`Owner account created for ${email}. The password was not saved as plain text.`);
  } finally {
    await database.close();
  }
}

main().catch((error) => {
  console.error(error.message);
  process.exitCode = 1;
});
