#!/usr/bin/env node
"use strict";
// Doc check for every Markdown file that git does not ignore, except CHANGELOG.md (it names past scripts): relative
// links and their #anchors exist, `npm run X` names a script, and backticked repo paths exist. Also runs markdownlint.
const fs = require("node:fs");
const path = require("node:path");
const { execFileSync, spawnSync } = require("node:child_process");

const ROOT = path.resolve(__dirname, "..");
const { scripts } = require("../package.json");
const PATH_RE = /^(test|scripts|lib|nodes|docs|resources|examples|\.github)\/[\w./-]*$/;

const git = (...args) => execFileSync("git", args, { cwd: ROOT, encoding: "utf8" });
const ignored = (file) => spawnSync("git", ["check-ignore", "-q", file], { cwd: ROOT }).status === 0;
const slug = (heading) =>
  heading
    .trim()
    .toLowerCase()
    .replace(/[^\p{L}\p{N}\s_-]/gu, "")
    .replace(/\s/g, "-");
// Text outside fenced blocks.
const prose = (file) => fs.readFileSync(file, "utf8").replace(/^(```|~~~)[\s\S]*?^\1/gm, "");

const files = git("ls-files", "-co", "--exclude-standard", "*.md").trim().split("\n");
const bad = [];
for (const rel of files) {
  if (rel === "CHANGELOG.md") continue;
  const file = path.join(ROOT, rel);
  for (const [, run, test] of fs.readFileSync(file, "utf8").matchAll(/npm (?:run ([\w:-]+)|(test)\b)/g))
    if (!Object.hasOwn(scripts, run ?? test)) bad.push(`${rel}: unknown npm script "${run ?? test}"`);
  const text = prose(file);
  for (const [, link] of text.replace(/`[^`]*`/g, "").matchAll(/\]\(([^)\s]+)\)/g)) {
    if (/^[a-z][a-z0-9+.-]*:/i.test(link)) continue;
    const [target, anchor] = link.split("#");
    const to = target ? path.resolve(path.dirname(file), target) : file;
    if (!fs.existsSync(to)) bad.push(`${rel}: broken link "${link}"`);
    else if (anchor && ![...prose(to).matchAll(/^#{1,6} (.+)$/gm)].some(([, h]) => slug(h) === anchor))
      bad.push(`${rel}: broken anchor "${link}"`);
  }
  for (const [, p] of text.matchAll(/`([^`\s]+)`/g))
    if (PATH_RE.test(p) && !fs.existsSync(path.join(ROOT, p)) && !ignored(p)) bad.push(`${rel}: missing path "${p}"`);
}
for (const line of bad) console.error(line);
// CLAUDE.md is only an import line.
const markdownlint = path.join(ROOT, "node_modules/markdownlint-cli2/markdownlint-cli2-bin.mjs");
const lint = spawnSync(process.execPath, [markdownlint, ...files.filter((file) => file !== "CLAUDE.md")], {
  cwd: ROOT,
  stdio: "inherit",
});
process.exitCode = bad.length || lint.status !== 0 ? 1 : 0;
