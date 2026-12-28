import { test } from "node:test";
import assert from "node:assert/strict";
import { createRequire } from "node:module";

// A service whose tests are run as CommonJS (tsx without "type": "module")
// loads the package with require.
test("the package loads with import and with require", async () => {
  const require = createRequire(import.meta.url);
  for (const [name, key] of [["@vanami/accounts", "Events"], ["@vanami/accounts/conformance", "conformance"]] as const) {
    assert.equal(typeof (await import(name))[key], "function", name);
    assert.equal(typeof require(name)[key], "function", `require ${name}`);
  }
});
