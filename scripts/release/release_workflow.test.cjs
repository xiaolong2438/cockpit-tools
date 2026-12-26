const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const { spawnSync } = require("node:child_process");
const test = require("node:test");

const workflowPath = path.join(__dirname, "..", "..", ".github", "workflows", "release.yml");
const workflow = fs.readFileSync(workflowPath, "utf8").replace(/\r\n/g, "\n");
const platforms = ["windows", "macos-aarch64", "macos-x86_64", "macos-universal", "linux"];

function jobBody(name) {
  const body = workflow.split(`\n  ${name}:\n`)[1];
  assert.ok(body, `missing ${name} job`);
  return body.split(/\n  [\w-]+:\n/)[0];
}

function assertOrder(body, ...steps) {
  let position = -1;
  for (const step of steps) {
    position = body.indexOf(step, position + 1);
    assert.notEqual(position, -1, `missing or out of order: ${step}`);
  }
}

// The fork publishes per-platform updates in parallel. The legacy manifest
// must remain usable until all platform artifacts have been verified.
test("stage the previous stable manifest before exposing a new release", () => {
  const prepare = jobBody("prepare-release");
  assert.match(prepare, /\.isDraft == false and \.isPrerelease == false and \.tagName !=/);
  assert.match(prepare, /gh release create "\$\{TAG\}"\s+\\\s+--draft/);
  assertOrder(prepare, 'gh release download "${PREVIOUS_TAG}"', 'test -s previous-release/latest.json',
    'cp previous-release/latest.json legacy-latest.json', '"version": "0.0.0"',
    'cp legacy-latest.json latest.json', 'gh release upload "${TAG}" latest.json --clobber',
    'gh release edit "${TAG}" --draft=false --prerelease=false --latest');
});

test("only replace latest.json after all platforms, then verify before checksums and opt-in Homebrew", () => {
  const finalize = jobBody("finalize-legacy-latest");
  const needs = finalize.split("runs-on:")[0];
  for (const platform of platforms) assert.ok(needs.includes(`- build-${platform}\n`));
  assertOrder(finalize, "verify_updater_signatures.cjs", "build_merged_latest_json.cjs", "jq -e",
    'gh release upload "v${VERSION}" latest.json', "verify_published_updater_manifests.cjs", "--legacy");
  assert.doesNotMatch(finalize, /--latest-base-url/);
  const checksums = jobBody("upload-checksums");
  assertOrder(checksums, "- finalize-legacy-latest", "test -s SHA256SUMS.txt", 'gh release upload "v${VERSION}" SHA256SUMS.txt');
  const homebrew = jobBody("update-homebrew-cask");
  assert.match(homebrew, /needs:\s+- prepare-release\s+- finalize-legacy-latest/);
  assert.match(homebrew, /github.repository == 'jlcodes99\/cockpit-tools' \|\| vars.ENABLE_HOMEBREW_RELEASE == 'true'/);
});

test("every platform verifies staged updater signatures before uploading nonempty assets", () => {
  for (const platform of platforms) {
    const body = jobBody(`build-${platform}`);
    assertOrder(body, "TAURI_SIGNING_PRIVATE_KEY:", "tauri build --ci", "stage_release_assets.cjs",
      'test "${#ASSETS[@]}" -gt 0', "verify_updater_signatures.cjs --assets-dir release-assets --config src-tauri/tauri.conf.json",
      'gh release upload "${TAG}" "${ASSETS[@]}" --clobber');
    assert.doesNotMatch(body, /build_merged_latest_json\.cjs/);
  }
});

test("parallel platform jobs verify exactly their uploaded targets at the versioned URL", () => {
  for (const [platform, targets] of [
    ["windows", "windows-x86_64-msi,windows-x86_64-nsis"],
    ["macos-aarch64", "darwin-aarch64-app"],
    ["macos-x86_64", "darwin-x86_64-app"],
    ["linux", "${{ matrix.targets }}"],
  ]) {
    const body = jobBody(`build-${platform}`);
    assertOrder(body, 'gh release upload "${TAG}" "${ASSETS[@]}"', "build_target_latest_json.cjs",
      `--targets "${targets}"`, 'gh release upload "v${VERSION}" target-manifests/*.json --clobber',
      "verify_published_updater_manifests.cjs", `--targets "${targets}"`,
      '--latest-base-url "https://github.com/${GITHUB_REPOSITORY}/releases/download/v${VERSION}"');
  }
});

test("macOS builds stage the correct bundle and architecture for each Tauri target", () => {
  for (const [target, arch] of [["aarch64", "aarch64"], ["x86_64", "x64"], ["universal", "universal"]]) {
    const body = jobBody(`build-macos-${target}`);
    assertOrder(body, `tauri build --ci --target ${target}-apple-darwin`, "--platform macos",
      `--mac-arch ${arch}`, `--assets-dir "target/${target}-apple-darwin/release/bundle"`);
  }
});

test("Universal builds independently and cannot replace either architecture's updater manifest", () => {
  const universal = jobBody("build-macos-universal");
  assert.match(universal, /needs:\s+- prepare-release\s+runs-on: macos/);
  assert.match(universal, /tauri build --ci --target universal-apple-darwin/);
  assert.doesNotMatch(universal, /build_target_latest_json|target-manifests|latest\.json/);
});

test("trusted main CI and platform release builds keep separate target caches", () => {
  const ci = fs.readFileSync(path.join(__dirname, "../../.github/workflows/build-matrix.yml"), "utf8");
  const cache = fs.readFileSync(path.join(__dirname, "../../.github/actions/host-build-cache/action.yml"), "utf8");
  assert.match(ci, /push:\s+branches:[\s\S]*?- "main"/);
  assert.match(ci, /uses: \.\/.github\/actions\/host-build-cache\s+with:\s+target: \$\{\{ matrix.cache_target \}\}/);
  for (const target of ["windows", "macos-aarch64", "macos-x86_64", "linux-x86_64", "linux-aarch64"]) {
    assert.ok(ci.includes(`cache_target: "${target}"`));
  }
  assert.match(cache, /shared-key: host-release-v2-\$\{\{ inputs.target \}\}/);
  assert.match(cache, /workspaces: "\. -> target"/);
  assert.match(cache, /cache-workspace-crates: "false"/);
  assert.match(cache, /save-if: .*github.event_name != 'pull_request'.*refs\/heads\/main/);
  assert.match(cache, /if: runner.os != 'macOS'/);
  for (const platform of platforms) {
    const target = platform === "linux" ? "linux-${{ matrix.label }}" : platform;
    assert.ok(jobBody(`build-${platform}`).includes(`key: ${target}-release`));
  }
});

// Exercise the Windows publication fallback and its public verification step
// with fake external commands, including a retry after partial publication.
function runPublishJob(overrides = {}) {
  const windows = jobBody("build-windows");
  const fallback = windows.slice(windows.indexOf("Ensure staged release is published"));
  const scripts = [...fallback.matchAll(/        run: \|\n((?:          .*\n|\n)+)/g)]
    .map((match) => match[1].replace(/^          /gm, ""));
  assert.equal(scripts.length, 2, "expected publication and verification shell steps");
  const bash = process.platform === "win32"
    ? process.env.SHELL || path.join(process.env.ProgramFiles, "Git", "bin", "bash.exe")
    : "bash";
  const result = spawnSync(bash, ["--noprofile", "--norc", "-e", "-o", "pipefail", "-c", `
    cp() { echo "COPY $*"; }
    gh() {
      case "$1 $2" in
        "release view") printf '%s\\n' "$TEST_DRAFT"; return "$TEST_VIEW_STATUS" ;;
        "release upload") echo "UPLOAD $*"; return "$TEST_UPLOAD_STATUS" ;;
        "release edit") echo "EDIT $*"; return "$TEST_EDIT_STATUS" ;;
        *) echo "Unexpected gh command: $*" >&2; return 99 ;;
      esac
    }
    node() { echo "VERIFY $*"; return "$TEST_VERIFY_STATUS"; }
    ${scripts.join("\n")}
  `], {
    encoding: "utf8",
    env: {
      ...process.env,
      VERSION: "1.2.3",
      GITHUB_REPOSITORY: "example/cockpit-tools",
      TEST_DRAFT: "true",
      TEST_VIEW_STATUS: "0",
      TEST_UPLOAD_STATUS: "0",
      TEST_EDIT_STATUS: "0",
      TEST_VERIFY_STATUS: "0",
      ...overrides,
    },
  });
  assert.ifError(result.error);
  return result;
}

test("failed public verification can be retried without overwriting a finalized manifest", () => {
  const first = runPublishJob({ TEST_VERIFY_STATUS: "1" });
  assert.equal(first.status, 1, first.stderr);
  assertOrder(first.stdout, "COPY release-metadata/legacy-latest.json latest.json",
    "UPLOAD release upload v1.2.3 latest.json --clobber", "EDIT release edit v1.2.3 --draft=false --prerelease=false --latest",
    "VERIFY scripts/release/verify_published_updater_manifests.cjs");

  const retry = runPublishJob({ TEST_DRAFT: "false" });
  assert.equal(retry.status, 0, retry.stderr);
  assert.doesNotMatch(retry.stdout, /COPY |UPLOAD |EDIT /);
  assert.match(retry.stdout, /VERIFY scripts\/release\/verify_published_updater_manifests\.cjs --version 1\.2\.3 --repo example\/cockpit-tools/);
  assert.ok(retry.stdout.includes("--latest-base-url https://github.com/example/cockpit-tools/releases/download/v1.2.3"));
});

test("verification failure still fails a retry of an already public release", () => {
  const result = runPublishJob({ TEST_DRAFT: "false", TEST_VERIFY_STATUS: "1" });
  assert.equal(result.status, 1, result.stderr);
  assert.doesNotMatch(result.stdout, /COPY |UPLOAD |EDIT /);
  assert.match(result.stdout, /VERIFY /);
});

test("an indeterminate draft status never overwrites the public manifest", () => {
  const result = runPublishJob({ TEST_DRAFT: "null" });
  assert.doesNotMatch(result.stdout, /COPY |UPLOAD |EDIT /);
});

test("release lookup, upload and publication failures stop before public verification", () => {
  for (const overrides of [
    { TEST_VIEW_STATUS: "1" },
    { TEST_UPLOAD_STATUS: "1" },
    { TEST_EDIT_STATUS: "1" },
  ]) {
    const result = runPublishJob(overrides);
    assert.equal(result.status, 1, result.stderr);
    assert.doesNotMatch(result.stdout, /VERIFY /);
    if (!overrides.TEST_EDIT_STATUS) assert.doesNotMatch(result.stdout, /EDIT /);
  }
});
