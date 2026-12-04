const assert = require("node:assert/strict");
const { spawnSync } = require("node:child_process");
const test = require("node:test");

const optionalTimestampWarning = {
  level: 40,
  msg: "Some release(s) did not have a releaseTimestamp, but as we're running with minimumReleaseAgeBehaviour=timestamp-optional, proceeding. See debug logs for more information",
};
const govulncheck = "go:golang.org/x/vuln/cmd/govulncheck";

function packageFile(packageFile, datasource, ...depNames) {
  return [
    {
      packageFile,
      deps: depNames.map((depName) => ({
        depName,
        datasource,
        currentValue: "1.0.0",
        currentVersion: "1.0.0",
      })),
    },
  ];
}

function validateLookup(warning, updateLookup = () => {}) {
  const config = {
    cargo: packageFile(
      "tests/interop/openpgp/Cargo.toml",
      "crate",
      "sequoia-openpgp",
    ),
    "github-actions": packageFile(
      ".github/workflows/renovate.yml",
      "github-tags",
      "actions/create-github-app-token",
    ),
    gomod: packageFile("go.mod", "go", "go", "google.golang.org/genproto/googleapis/rpc"),
    mise: packageFile(
      ".config/mise/config.toml",
      "go",
      "go",
      "npm:release-please",
      govulncheck,
    ),
    dockerfile: packageFile(
      ".github/renovate.Dockerfile",
      "docker",
      "docker.io/renovate/renovate",
    ),
  };
  config.dockerfile[0].deps[0].currentVersionTimestamp = "2026-10-01T00:00:00Z";
  const lookup = structuredClone(config);
  updateLookup(lookup);
  const records = [
    { msg: "Found .github/renovate.json config file" },
    { msg: "packageFiles", config },
    warning,
    { msg: "packageFiles with updates", config: lookup },
  ];
  const result = spawnSync(
    process.execPath,
    [".github/scripts/renovate-evidence.cjs", "lookup"],
    {
      input: records.map((record) => JSON.stringify(record)).join("\n") + "\n",
      encoding: "utf8",
    },
  );
  assert.ifError(result.error);
  return result;
}

test("accepts an optional timestamp warning after successful dependency lookup", () => {
  const { status, stdout, stderr } = validateLookup(optionalTimestampWarning);
  assert.equal(status, 0, stderr);
  assert.match(stdout, /Missing optional release timestamps/);
});

test("rejects unrelated warnings and errors even when lookup otherwise succeeds", () => {
  const unrelated = validateLookup({ level: 40, msg: "Failed to fetch releases" });
  const error = validateLookup({ ...optionalTimestampWarning, level: 50 });
  assert.equal(unrelated.status, 1, unrelated.stderr);
  assert.equal(error.status, 1, error.stderr);
  assert.match(unrelated.stderr, /"messageFingerprint":"[0-9a-f]{16}"/);
  assert.doesNotMatch(unrelated.stderr, /Failed to fetch releases/);
});

test("rejects a failed representative lookup despite the optional timestamp warning", () => {
  const { status, stderr } = validateLookup(optionalTimestampWarning, (lookup) => {
    const scanner = lookup.mise[0].deps.find((dep) => dep.depName === govulncheck);
    assert.ok(scanner);
    scanner.skipReason = "lookup-failed";
  });
  assert.equal(status, 1, stderr);
});
