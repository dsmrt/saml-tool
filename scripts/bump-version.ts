#!/usr/bin/env bun
/**
 * Determine the next semver version from Conventional Commits since the last
 * `v*` git tag, and optionally update package.json.
 *
 * Usage:
 *   bun scripts/bump-version.ts                    # bump package.json if needed
 *   bun scripts/bump-version.ts --dry-run          # print decision without editing files
 *   bun scripts/bump-version.ts --github-output $GITHUB_OUTPUT
 */
import { appendFileSync, readFileSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { parseArgs } from "node:util";

export type BumpLevel = "major" | "minor" | "patch" | null;

export interface CommitInfo {
  subject: string;
  body: string;
}

const CONVENTIONAL_RE = /^([a-z]+)(?:\(([^)]+)\))?(!)?:\s+(.+)$/;
const BREAKING_FOOTER_RE = /^BREAKING[ -]CHANGE:\s+/m;
const PATCH_TYPES = new Set(["fix", "perf", "revert"]);

const BUMP_RANK: Record<Exclude<BumpLevel, null>, number> = {
  patch: 1,
  minor: 2,
  major: 3,
};

/** Determine the semver bump implied by a single commit. */
export function classifyCommit(commit: CommitInfo): BumpLevel {
  const match = commit.subject.trim().match(CONVENTIONAL_RE);
  if (!match) {
    return BREAKING_FOOTER_RE.test(commit.body) ? "major" : null;
  }

  const [, type, , bang] = match;
  if (bang === "!" || BREAKING_FOOTER_RE.test(commit.body)) {
    return "major";
  }
  if (type === "feat") {
    return "minor";
  }
  if (type && PATCH_TYPES.has(type)) {
    return "patch";
  }
  return null;
}

/** Determine the highest semver bump across a list of commits. */
export function determineBump(commits: CommitInfo[]): BumpLevel {
  let highest: BumpLevel = null;
  for (const commit of commits) {
    const level = classifyCommit(commit);
    if (!level) continue;
    if (!highest || BUMP_RANK[level] > BUMP_RANK[highest]) {
      highest = level;
    }
    if (highest === "major") break;
  }
  return highest;
}

/** Apply a semver bump to a `major.minor.patch` version string. */
export function incrementVersion(version: string, bump: Exclude<BumpLevel, null>): string {
  const match = version.trim().match(/^(\d+)\.(\d+)\.(\d+)$/);
  if (!match) {
    throw new Error(`Invalid semver version: '${version}'`);
  }
  const major = Number(match[1]);
  const minor = Number(match[2]);
  const patch = Number(match[3]);

  switch (bump) {
    case "major":
      return `${major + 1}.0.0`;
    case "minor":
      return `${major}.${minor + 1}.0`;
    case "patch":
      return `${major}.${minor}.${patch + 1}`;
  }
}

const RECORD_SEP = "\x1e";
const FIELD_SEP = "\x1f";

/** Parse `git log --format=%s%x1f%b%x1e` output into CommitInfo records. */
export function parseGitLog(output: string): CommitInfo[] {
  return output
    .split(RECORD_SEP)
    .map((record) => record.trim())
    .filter(Boolean)
    .map((record) => {
      const [subject = "", ...rest] = record.split(FIELD_SEP);
      return {
        subject: subject.trim(),
        body: rest.join(FIELD_SEP).trim(),
      };
    });
}

async function getLatestVersionTag(): Promise<string | null> {
  const result = await Bun.$`git describe --tags --abbrev=0 --match "v[0-9]*.[0-9]*.[0-9]*"`
    .nothrow()
    .quiet();
  if (result.exitCode !== 0) return null;
  const tag = result.stdout.toString().trim();
  return tag || null;
}

async function getCommitsSince(tag: string | null): Promise<CommitInfo[]> {
  const range = tag ? `${tag}..HEAD` : "HEAD";
  const format = `%s%x1f%b%x1e`;
  const output = await Bun.$`git log ${range} --format=${format}`.text();
  return parseGitLog(output);
}

function writeGithubOutput(path: string, outputs: Record<string, string>) {
  const lines = Object.entries(outputs)
    .map(([k, v]) => `${k}=${v}`)
    .join("\n");
  appendFileSync(path, `${lines}\n`);
}

async function main() {
  const { values } = parseArgs({
    args: process.argv.slice(2),
    options: {
      "dry-run": { type: "boolean", default: false },
      "github-output": { type: "string" },
    },
    allowPositionals: false,
  });

  const pkgPath = resolve(import.meta.dir, "../package.json");
  const pkgRaw = readFileSync(pkgPath, "utf-8");
  const pkg = JSON.parse(pkgRaw) as { version: string };

  const lastTag = await getLatestVersionTag();
  const commits = await getCommitsSince(lastTag);
  const bump = determineBump(commits);

  console.log(`Current version: ${pkg.version} (last tag: ${lastTag ?? "none"})`);
  console.log(`Commits since last tag: ${commits.length}`);

  if (!bump) {
    console.log("No releasable conventional commits found; skipping version bump.");
    if (values["github-output"]) {
      writeGithubOutput(values["github-output"], {
        bumped: "false",
        version: pkg.version,
        tag: `v${pkg.version}`,
        bump: "",
      });
    }
    return;
  }

  const nextVersion = incrementVersion(pkg.version, bump);
  const nextTag = `v${nextVersion}`;
  console.log(`Bump: ${bump} (${pkg.version} → ${nextVersion})`);

  if (!values["dry-run"]) {
    const updated = pkgRaw.replace(
      /("version"\s*:\s*)"[^"]+"/,
      `$1"${nextVersion}"`,
    );
    if (updated === pkgRaw) {
      throw new Error("Failed to update version field in package.json");
    }
    writeFileSync(pkgPath, updated);
    console.log(`✓ Updated package.json to ${nextVersion}`);
  } else {
    console.log(`(dry-run) Would update package.json to ${nextVersion} and tag ${nextTag}`);
  }

  if (values["github-output"]) {
    writeGithubOutput(values["github-output"], {
      bumped: "true",
      version: nextVersion,
      tag: nextTag,
      bump,
    });
  }
}

if (import.meta.main) {
  await main();
}
