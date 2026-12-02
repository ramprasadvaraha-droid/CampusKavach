import { spawnSync } from "node:child_process";
import { readdir, readFile } from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";

const projectRoot = path.dirname(path.dirname(fileURLToPath(import.meta.url)));
const sourceFiles = [path.join(projectRoot, "server.mjs")];

async function collectModuleFiles(directory) {
  for (const entry of await readdir(directory, { withFileTypes: true })) {
    const entryPath = path.join(directory, entry.name);
    if (entry.isDirectory()) await collectModuleFiles(entryPath);
    else if (entry.isFile() && (entry.name.endsWith(".mjs") || entry.name.endsWith(".js"))) sourceFiles.push(entryPath);
  }
}

for (const directory of ["api", "lib", "scripts"]) {
  await collectModuleFiles(path.join(projectRoot, directory));
}

for (const filePath of sourceFiles) {
  const result = spawnSync(process.execPath, ["--check", filePath], { encoding: "utf8" });
  if (result.status !== 0) {
    process.stderr.write(result.stderr || `${filePath} failed syntax validation.\n`);
    process.exit(result.status || 1);
  }
}

JSON.parse(await readFile(path.join(projectRoot, "vercel.json"), "utf8"));
JSON.parse(await readFile(path.join(projectRoot, "package.json"), "utf8"));
console.log(`Validated ${sourceFiles.length} JavaScript modules and deployment manifests.`);