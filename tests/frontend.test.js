import test from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import vm from "node:vm";

test("StockControl browser script has valid JavaScript syntax", async () => {
  const html = await readFile(new URL("../public/index.html", import.meta.url), "utf8");
  const scripts = [...html.matchAll(/<script>([\\s\\S]*?)<\\/script>/gi)];
  assert.ok(scripts.length > 0, "Expected an inline application script");
  for (const script of scripts) {
    assert.doesNotThrow(() => new vm.Script(script[1]), "Inline application script must parse");
  }
});
