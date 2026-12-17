#!/usr/bin/env node
// Work out which CI jobs a set of changed paths concerns. Only used for pull
// requests: the "run everything" cases are decided in the workflow itself.
//
// Only node builtins and ./lib.js are used: the `discover` job runs this
// without `npm install`.
import { existsSync, readdirSync } from "node:fs";
import { fileURLToPath } from "node:url";

import {
  SUBMODULE_PLUGINS_DIR,
  listPluginDirs,
  resolveDependencies,
} from "./lib.js";

const SUBMODULE_PREFIX = "open-bastion/llng/plugins/";

/**
 * @param {string[]} paths changed paths, relative to the repository root
 * @param {Map<string, string[]|null>} closures plugin -> its resolved
 *   closure (itself included, as `prepare` builds it). `null` means the
 *   resolution failed: the plugin is then always selected, so that its own
 *   job reports the error.
 * @param {string[]} [submodulePlugins] plugins living in the submodule root
 */
export function affected(paths, closures, submodulePlugins = []) {
  const changed = new Set();
  const flags = { store: false, autoconfig: false, overrides: false };

  for (const raw of paths) {
    const p = raw.replace(/^\.\//, "");
    if (!p || p.endsWith(".md")) continue;
    if (p === "open-bastion" || p === ".gitmodules") {
      for (const n of submodulePlugins) changed.add(n);
      flags.overrides = true;
      continue;
    }
    let m = /^plugins\/([^/]+)\//.exec(p);
    if (m) {
      changed.add(m[1]);
    } else if (p.startsWith(SUBMODULE_PREFIX)) {
      changed.add(p.slice(SUBMODULE_PREFIX.length).split("/")[0]);
    }
    if (/(^|\/)plugins\/[^/]+\/manager-overrides\//.test(p)) {
      flags.overrides = true;
    }
    if (p.startsWith("store/")) {
      flags.store = true;
      if (p === "store/scripts/llng-build-manager-files") flags.overrides = true;
    } else if (p.startsWith("debian/")) {
      flags.autoconfig = true;
    }
  }

  const selected = [];
  for (const [name, closure] of closures) {
    if (closure === null || closure.some((n) => changed.has(n))) {
      selected.push(name);
    }
  }
  return { plugins: selected.sort(), ...flags };
}

async function buildClosures() {
  const closures = new Map();
  for (const name of await listPluginDirs()) {
    try {
      closures.set(name, await resolveDependencies(name));
    } catch {
      closures.set(name, null);
    }
  }
  return closures;
}

function submodulePluginNames() {
  if (!existsSync(SUBMODULE_PLUGINS_DIR)) return [];
  return readdirSync(SUBMODULE_PLUGINS_DIR, { withFileTypes: true })
    .filter((e) => e.isDirectory())
    .map((e) => e.name);
}

async function readStdin() {
  const chunks = [];
  for await (const c of process.stdin) chunks.push(c);
  return Buffer.concat(chunks).toString("utf8");
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const closures = await buildClosures();
  const paths = (await readStdin()).split("\0").filter(Boolean);
  const out = affected(paths, closures, submodulePluginNames());
  console.log(JSON.stringify(out));
}
