import assert from "node:assert/strict";
import test from "node:test";

import { affected } from "../affected.js";

// leaf, base <- mid <- top (depends), tester (test_depends: base, mid),
// ob-a/ob-b live in the submodule, broken failed to resolve.
const closures = new Map([
  ["leaf", ["leaf"]],
  ["base", ["base"]],
  ["mid", ["base", "mid"]],
  ["top", ["base", "mid", "top"]],
  ["tester", ["base", "mid", "tester"]],
  ["par", ["base", "par"]],
  ["ob-a", ["ob-a"]],
  ["ob-b", ["ob-a", "ob-b"]],
  ["broken", null],
]);
const SUB = ["ob-a", "ob-b"];
const run = (paths) => affected(paths, closures, SUB);
// "broken" is always selected
const sel = (...names) => [...names, "broken"].sort();
const NO_FLAGS = { store: false, autoconfig: false, overrides: false };

test("a leaf plugin selects only itself", () => {
  assert.deepEqual(run(["plugins/leaf/lib/X.pm"]), {
    plugins: sel("leaf"),
    ...NO_FLAGS,
  });
});

test("dependents are selected through depends (transitive) and test_depends", () => {
  assert.deepEqual(run(["plugins/base/lib/X.pm"]).plugins, sel("base", "mid", "top", "tester", "par"));
  assert.deepEqual(run(["plugins/mid/plugin.json"]).plugins, sel("mid", "top", "tester"));
});

test("test_depends of a dependency does not propagate", () => {
  // tester is only a test dependency of nobody here; top depends on mid
  // but must not be pulled in by changes to tester.
  assert.deepEqual(run(["plugins/tester/t/a.t"]).plugins, sel("tester"));
  assert.deepEqual(run(["plugins/top/t/a.t"]).plugins, sel("top"));
});

test("submodule plugin paths and the gitlink", () => {
  assert.deepEqual(run(["open-bastion/llng/plugins/ob-a/x"]).plugins, sel("ob-a", "ob-b"));
  const r = run(["open-bastion"]);
  assert.deepEqual(r.plugins, sel("ob-a", "ob-b"));
  assert.equal(r.overrides, true);
  assert.equal(run([".gitmodules"]).overrides, true);
});

test("markdown only changes select nothing but unresolvable plugins", () => {
  const r = run(["README.md", "plugins/leaf/README.md", "CHANGELOG.md"]);
  assert.deepEqual(r, { plugins: sel(), ...NO_FLAGS });
});

test("mcp/ and workflow paths select nothing (the workflow runs everything itself)", () => {
  for (const p of ["mcp/lib.js", "mcp/test/junit.test.js", ".github/workflows/test.yml"]) {
    assert.deepEqual(run([p]), { plugins: sel(), ...NO_FLAGS });
  }
});

test("store, build-manager script and debian", () => {
  assert.deepEqual(run(["store/t/a.t"]), { plugins: sel(), ...NO_FLAGS, store: true });
  const s = run(["store/scripts/llng-build-manager-files"]);
  assert.ok(s.store && s.overrides);
  assert.deepEqual(run(["debian/control"]), { plugins: sel(), ...NO_FLAGS, autoconfig: true });
});

test("manager-overrides set the overrides flag", () => {
  const r = run(["plugins/leaf/manager-overrides/leaf.json"]);
  assert.equal(r.overrides, true);
  assert.deepEqual(r.plugins, sel("leaf"));
  assert.equal(run(["open-bastion/llng/plugins/ob-a/manager-overrides/a.json"]).overrides, true);
});

test("unknown paths select nothing", () => {
  assert.deepEqual(run(["rpm/foo.spec", "crowdsec-filters/x.yaml", ".github/workflows/other.yml"]), {
    plugins: sel(),
    ...NO_FLAGS,
  });
});
