import test from "node:test";
import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import vm from "node:vm";

test("StockControl browser script has valid JavaScript syntax", async () => {
  const html = await readFile(new URL("../public/index.html", import.meta.url), "utf8");
  const scripts = [...html.matchAll(/<script>([\s\S]*?)<\/script>/gi)];
  assert.ok(scripts.length > 0, "Expected an inline application script");
  for (const script of scripts) {
    assert.doesNotThrow(() => new vm.Script(script[1]), "Inline application script must parse");
  }
});


test("stock action buttons have a scoped permission flag and return form handler matches its form id", async () => {
  const html = await readFile(new URL("../public/index.html", import.meta.url), "utf8");
  const renderItems = html.slice(html.indexOf("function renderItems()"), html.indexOf("function renderMovements()"));
  assert.match(renderItems, /const canManageStock = \["admin", "warehouse", "stock_manager"\]\.includes\(state\.user\?\.role\)/);
  assert.match(html, /<form id="returnForm"/);
  assert.match(html, /\$\("returnForm"\)\.onsubmit/);
  assert.doesNotMatch(html, /\$\("retForm"\)\.onsubmit/);
});

test("all twelve showroom stands are offered in the stand selector", async () => {
  const html = await readFile(new URL("../public/index.html", import.meta.url), "utf8");
  assert.match(html, /Array\.from\(\{length:12\}/);
  assert.match(html, /data-stand-type/);
});


test("management tabs are enabled after login for admin and stock manager roles", async () => {
  const html = await readFile(new URL("../public/index.html", import.meta.url), "utf8");
  assert.match(html, /\["managementTabBtn","stocktakeTabBtn","reportsTabBtn"\]\.forEach\(id=>\$\(id\)\.classList\.toggle\("hidden",!isStockManager\)\)/);
  assert.match(html, /\$\("auditTabBtn"\)\.classList\.toggle\("hidden",\s*!isStockManager\)/);
  assert.doesNotMatch(html, /const managerExtras=\["admin","stock_manager"\]\.includes\(state\.user\?\.role\)/);
});

test("dashboard API does not calculate or expose stock cost values", async () => {
  const worker = await readFile(new URL("../public/_worker.js", import.meta.url), "utf8");
  assert.doesNotMatch(worker, /stockCostValue/);
});
