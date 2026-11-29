import { describe, expect, test } from "bun:test";
import {
  classifyCommit,
  determineBump,
  incrementVersion,
  parseGitLog,
} from "./bump-version";

describe("classifyCommit", () => {
  test("classifies patch types (fix, perf, revert)", () => {
    expect(classifyCommit({ subject: "fix: handle empty relay state", body: "" })).toBe("patch");
    expect(classifyCommit({ subject: "fix(cli): parse profile flag (#12)", body: "" })).toBe("patch");
    expect(classifyCommit({ subject: "perf: cache xml parser", body: "" })).toBe("patch");
    expect(classifyCommit({ subject: "revert: undo previous change", body: "" })).toBe("patch");
  });

  test("classifies feat as minor", () => {
    expect(classifyCommit({ subject: "feat: add profiles support (#5)", body: "" })).toBe("minor");
    expect(classifyCommit({ subject: "feat(init): scaffold saml-config.ts", body: "" })).toBe("minor");
  });

  test("classifies breaking changes as major", () => {
    expect(classifyCommit({ subject: "feat!: move configs to ~/.saml-tool", body: "" })).toBe("major");
    expect(classifyCommit({ subject: "refactor(cli)!: drop old flag", body: "" })).toBe("major");
    expect(
      classifyCommit({
        subject: "feat: move configs to ~/.saml-tool",
        body: "Some details\n\nBREAKING CHANGE: configs now live in ~/.saml-tool",
      }),
    ).toBe("major");
    expect(
      classifyCommit({
        subject: "chore: cleanup",
        body: "BREAKING-CHANGE: removed legacy behavior",
      }),
    ).toBe("major");
  });

  test("ignores non-releasing commit types and non-conventional messages", () => {
    expect(classifyCommit({ subject: "chore: update deps", body: "" })).toBeNull();
    expect(classifyCommit({ subject: "chore(release): v0.2.0", body: "" })).toBeNull();
    expect(classifyCommit({ subject: "docs: update README", body: "" })).toBeNull();
    expect(classifyCommit({ subject: "ci: add workflow", body: "" })).toBeNull();
    expect(classifyCommit({ subject: "test: add profile tests", body: "" })).toBeNull();
    expect(classifyCommit({ subject: "refactor: simplify helper", body: "" })).toBeNull();
    expect(classifyCommit({ subject: "Move configs to ~/.saml-tool (#5)", body: "" })).toBeNull();
  });
});

describe("determineBump", () => {
  test("picks the highest bump across commits", () => {
    expect(
      determineBump([
        { subject: "docs: update readme", body: "" },
        { subject: "fix: small bug", body: "" },
        { subject: "feat: new flag", body: "" },
      ]),
    ).toBe("minor");

    expect(
      determineBump([
        { subject: "fix: small bug", body: "" },
        { subject: "feat!: breaking change", body: "" },
        { subject: "feat: another feature", body: "" },
      ]),
    ).toBe("major");

    expect(
      determineBump([
        { subject: "chore: lint", body: "" },
        { subject: "docs: typo", body: "" },
      ]),
    ).toBeNull();
  });
});

describe("incrementVersion", () => {
  test("increments major, minor, and patch", () => {
    expect(incrementVersion("0.1.0", "patch")).toBe("0.1.1");
    expect(incrementVersion("0.1.5", "minor")).toBe("0.2.0");
    expect(incrementVersion("0.1.5", "major")).toBe("1.0.0");
    expect(incrementVersion("1.2.3", "major")).toBe("2.0.0");
  });

  test("throws on invalid semver", () => {
    expect(() => incrementVersion("v0.1.0", "patch")).toThrow();
    expect(() => incrementVersion("0.1", "patch")).toThrow();
  });
});

describe("parseGitLog", () => {
  test("parses multiple commit records with multiline bodies", () => {
    const raw =
      "feat: add profiles\x1fBody line 1\nBody line 2\x1e" +
      "fix: bug\x1f\x1e";
    expect(parseGitLog(raw)).toEqual([
      { subject: "feat: add profiles", body: "Body line 1\nBody line 2" },
      { subject: "fix: bug", body: "" },
    ]);
  });
});
