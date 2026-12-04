import { execFileSync, spawnSync } from "node:child_process";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";

const projectRoot = resolve(fileURLToPath(new URL("..", import.meta.url)));
const repositoryRoot = resolve(projectRoot, "..");
const prettierCli = fileURLToPath(
  new URL("../node_modules/prettier/bin/prettier.cjs", import.meta.url),
);
const supportedFile =
  /\.(?:css|html|js|jsx|json|jsonc|md|mjs|ts|tsx|yaml|yml)$/i;

function gitOutput(args) {
  return execFileSync("git", args, {
    cwd: repositoryRoot,
    encoding: "utf8",
  });
}

function pathsFromGit(args) {
  return gitOutput(args).split("\0").filter(Boolean);
}

let base = process.env.FORMAT_BASE?.trim();
if (!base || /^0+$/.test(base)) {
  try {
    base = gitOutput(["merge-base", "HEAD", "origin/master"]).trim();
  } catch {
    base = "";
  }
}

const changed = new Set();
if (base) {
  for (const path of pathsFromGit([
    "diff",
    "--name-only",
    "--diff-filter=ACMR",
    "-z",
    base,
    "HEAD",
  ])) {
    changed.add(path);
  }
}
for (const path of pathsFromGit([
  "diff",
  "--name-only",
  "--diff-filter=ACMR",
  "-z",
])) {
  changed.add(path);
}
for (const path of pathsFromGit([
  "diff",
  "--cached",
  "--name-only",
  "--diff-filter=ACMR",
  "-z",
])) {
  changed.add(path);
}
for (const path of pathsFromGit([
  "ls-files",
  "--others",
  "--exclude-standard",
  "-z",
])) {
  changed.add(path);
}

const files = [...changed].filter((path) => supportedFile.test(path)).sort();

if (files.length === 0) {
  console.log("No changed Prettier-supported files.");
  process.exit(0);
}

const result = spawnSync(process.execPath, [prettierCli, "--check", ...files], {
  cwd: repositoryRoot,
  stdio: "inherit",
});

if (result.error) {
  console.error(result.error.message);
  process.exit(1);
}
process.exit(result.status ?? 1);
