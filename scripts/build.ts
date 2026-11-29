#!/usr/bin/env bun
/**
 * Compile the CLI into standalone executables (Bun runtime included, so users
 * need nothing installed).
 *
 *   bun run build                        # current platform → dist/saml-tool
 *   bun run build:all                    # every release target → dist/saml-tool-<os>-<arch>
 *   bun scripts/build.ts --target bun-linux-x64 --target bun-windows-x64
 */
import { parseArgs } from "node:util";
import { rm } from "node:fs/promises";
import { resolve } from "node:path";
import tailwind from "bun-plugin-tailwind";

const RELEASE_TARGETS = [
  "bun-darwin-arm64",
  "bun-darwin-x64",
  "bun-linux-x64",
  "bun-linux-arm64",
  "bun-linux-x64-musl", // Alpine and other musl-based distros
  "bun-linux-arm64-musl",
  "bun-windows-x64",
] as const satisfies Bun.Build.CompileTarget[];

const ROOT = resolve(import.meta.dir, "..");
const ENTRY = resolve(ROOT, "cli/index.ts");
const OUT_DIR = resolve(ROOT, "dist");

const { values } = parseArgs({
  args: process.argv.slice(2),
  options: {
    all: { type: "boolean", default: false },
    target: { type: "string", multiple: true },
  },
});

const targets: (Bun.Build.CompileTarget | undefined)[] = values.all
  ? [...RELEASE_TARGETS]
  : ((values.target as Bun.Build.CompileTarget[] | undefined) ?? [undefined]);

await rm(OUT_DIR, { recursive: true, force: true });

for (const target of targets) {
  const name = target ? `saml-tool-${target.replace(/^bun-/, "")}` : "saml-tool";
  const outfile = resolve(OUT_DIR, target?.includes("windows") ? `${name}.exe` : name);

  const result = await Bun.build({
    entrypoints: [ENTRY],
    compile: {
      ...(target && { target }), // omitted → current platform
      outfile,
      // Don't let a bunfig.toml in the user's working directory change runtime behavior.
      autoloadBunfig: false,
    },
    // Needed to bundle the receiver UI's Tailwind CSS (bunfig.toml only applies to `bun run`).
    plugins: [tailwind],
    minify: true,
    define: { "process.env.NODE_ENV": JSON.stringify("production") },
  });

  if (!result.success) {
    for (const log of result.logs) console.error(log);
    console.error(`✖ Build failed for ${target ?? "current platform"}`);
    process.exit(1);
  }

  const size = (Bun.file(outfile).size / 1024 / 1024).toFixed(1);
  console.log(`✓ ${outfile.replace(`${ROOT}/`, "")} (${size} MB)`);
}
