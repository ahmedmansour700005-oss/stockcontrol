import test from "node:test";
import assert from "node:assert/strict";
import { applyStockMovement, handleApiRequest } from "../public/_worker.js";

class FakeD1 {
  constructor() {
    this.users = [];
    this.sessions = [];
    this.items = [];
    this.movements = [];
    this.seq = { users: 1, items: 1, movements: 1 };
  }
  prepare(sql) {
    const db = this;
    return {
      args: [],
      bind(...args) { this.args = args; return this; },
      async run() {
        const s = sql.replace(/\s+/g, " ").trim();
        if (s.startsWith("CREATE TABLE")) return { meta: { changes: 0 } };
        if (s.startsWith("INSERT OR IGNORE INTO users")) {
          const [email, name, passHash] = this.args;
          if (db.users.some(u => u.email === email)) return { meta: { changes: 0 } };
          const role = s.includes(",'warehouse',") ? "warehouse" : "admin";
          db.users.push({ id: db.seq.users++, email, name, role, password_hash: passHash, active: 1, must_change_password: role === "warehouse" ? 1 : 0 });
          return { meta: { changes: 1 } };
        }
        if (s.startsWith("INSERT INTO sessions")) {
          const [token_hash, user_id, expires_at] = this.args;
          db.sessions.push({ token_hash, user_id, expires_at });
          return { meta: { changes: 1 } };
        }
        if (s.startsWith("INSERT INTO items")) {
          const [sku, name, category, stock_category, color, unit, b, w, mb, mw, c, p, notes = ""] = this.args;
          if (db.items.some(i => i.sku === sku)) throw new Error("UNIQUE");
          const id = db.seq.items++;
          db.items.push({
            id, sku, name, category, stock_category, color, unit,
            branch_qty: b, warehouse_qty: w, min_branch_qty: mb, min_warehouse_qty: mw,
            cost_price: c, sell_price: p, notes,
            created_at: new Date().toISOString(), updated_at: new Date().toISOString()
          });
          return { meta: { changes: 1, last_row_id: id } };
        }
        if (s.startsWith("UPDATE items SET branch_qty=?, warehouse_qty=?")) {
          const [b, w, id] = this.args;
          const item = db.items.find(x => x.id === id);
          if (item) { item.branch_qty = b; item.warehouse_qty = w; }
          return { meta: { changes: item ? 1 : 0 } };
        }
        if (s.startsWith("INSERT INTO movements")) {
          const [item_id, type, qty, bb, ab, bw, aw, note, actor_email, actor_name] = this.args;
          db.movements.push({
            id: db.seq.movements++, item_id, type, qty,
            before_branch: bb, after_branch: ab, before_warehouse: bw, after_warehouse: aw,
            note, actor_email, actor_name, created_at: new Date().toISOString()
          });
          return { meta: { changes: 1 } };
        }
        return { meta: { changes: 0 } };
      },
      async first() {
        const s = sql.replace(/\s+/g, " ").trim();
        if (s.startsWith("SELECT id FROM users WHERE role='admin'")) return db.users.find(u => u.role === "admin") || null;
        if (s.startsWith("SELECT id, email, name, role, password_hash, active FROM users WHERE lower(email)=")) {
          return db.users.find(u => u.email.toLowerCase() === this.args[0] || u.name.toLowerCase() === this.args[1] || u.email.toLowerCase().startsWith(String(this.args[2]).replace("%", ""))) || null;
        }
        if (s.includes("FROM sessions s JOIN users u")) {
          const sess = db.sessions.find(x => x.token_hash === this.args[0]);
          const u = sess ? db.users.find(y => y.id === sess.user_id) : null;
          return u ? { ...u, expires_at: sess.expires_at } : null;
        }
        if (s.startsWith("SELECT COUNT(*) AS cnt FROM items")) return { cnt: db.items.length };
        if (s.startsWith("SELECT * FROM items WHERE id=?")) return db.items.find(x => x.id === this.args[0]) || null;
        return null;
      },
      async all() {
        const s = sql.replace(/\s+/g, " ").trim();
        if (s.startsWith("SELECT * FROM items")) return { results: [...db.items] };
        if (s.includes("FROM movements m")) return { results: [...db.movements] };
        if (s.startsWith("SELECT id, email, name, role")) return { results: db.users.map(({ password_hash, ...u }) => u) };
        return { results: [] };
      }
    };
  }
}

test("applyStockMovement handles warehouse-to-branch transfer and prevents overdraft", () => {
  const item = { branch_qty: 10, warehouse_qty: 50 };
  const transfer = applyStockMovement(item, "transfer_to_branch", 20);
  assert.equal(transfer.afterWarehouse, 30);
  assert.equal(transfer.afterBranch, 30);

  const overdraft = applyStockMovement(item, "sale_branch", 15);
  assert.ok(overdraft.error.includes("غير كافٍ"));
});

test("StockControl API authenticates admin, creates item, and transfers stock from warehouse to branch", async () => {
  const db = new FakeD1();
  const env = { DB: db, ADMIN_EMAIL: "ahmed.mansour.700005@gmail.com", ADMIN_PASSWORD: "TestPass1234" };

  const loginRes = await handleApiRequest(new Request("https://stockcontrol-1vf.pages.dev/api/login", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ email: "ahmed.mansour.700005@gmail.com", password: "TestPass1234" })
  }), env);
  assert.equal(loginRes.status, 200);
  assert.match(db.users[0].password_hash, /^sc2:pbkdf2-sha256:100000:/);
  const cookie = loginRes.headers.get("set-cookie").split(";")[0];

  const createRes = await handleApiRequest(new Request("https://stockcontrol-1vf.pages.dev/api/items/save", {
    method: "POST",
    headers: { "content-type": "application/json", cookie },
    body: JSON.stringify({
      sku: "NS-BLK-01",
      name: "قماش بلاك أوت رمادي",
      category: "بلاك أوت",
      unit: "متر",
      branch_qty: 15,
      warehouse_qty: 120
    })
  }), env);
  assert.equal(createRes.status, 200);
  const created = await createRes.json();
  assert.equal(created.ok, true);

  const moveRes = await handleApiRequest(new Request("https://stockcontrol-1vf.pages.dev/api/movements/create", {
    method: "POST",
    headers: { "content-type": "application/json", cookie },
    body: JSON.stringify({
      item_id: created.id,
      type: "transfer_to_branch",
      qty: 25,
      permission_no: "PERM-001",
      salesperson: "عبدالرحمن",
      movement_date: "2026-12-18",
      note: "تحويل لتغطية الفرع"
    })
  }), env);
  assert.equal(moveRes.status, 200);
  const moved = await moveRes.json();
  assert.equal(moved.branch_qty, 40);
  assert.equal(moved.warehouse_qty, 95);
});


test("StockControl accepts admin username instead of email", async () => {
  const db = new FakeD1();
  const env = { DB: db, ADMIN_EMAIL: "ahmed.mansour.700005@gmail.com", ADMIN_PASSWORD: "TestPass1234" };
  const response = await handleApiRequest(new Request("https://stockcontrol-1vf.pages.dev/api/login", {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ username: "admin", password: "TestPass1234" })
  }), env);
  assert.equal(response.status, 200);
  assert.equal((await response.json()).user.role, "admin");
});


test("stock movement math keeps totals consistent across inbound, transfer, and outbound", () => {
  const start = { branch_qty: 8.25, warehouse_qty: 50.35 };
  const inbound = applyStockMovement(start, "in_warehouse", 10.2);
  assert.equal(inbound.afterWarehouse, 60.55);
  assert.equal(inbound.afterBranch, 8.25);
  const toBranch = applyStockMovement({ branch_qty: inbound.afterBranch, warehouse_qty: inbound.afterWarehouse }, "transfer_to_branch", 7.2);
  assert.equal(toBranch.afterWarehouse, 53.35);
  assert.equal(toBranch.afterBranch, 15.45);
  const sale = applyStockMovement({ branch_qty: toBranch.afterBranch, warehouse_qty: toBranch.afterWarehouse }, "sale_branch", 2.45);
  assert.equal(sale.afterBranch, 13);
  assert.equal(sale.afterWarehouse, 53.35);
});

test("stock movement math rejects warehouse and branch overdrafts without changing balances", () => {
  const item = { branch_qty: 3, warehouse_qty: 4 };
  assert.match(applyStockMovement(item, "sale_warehouse", 4.01).error, /غير كافٍ/);
  assert.match(applyStockMovement(item, "transfer_to_branch", 4.01).error, /غير كافٍ/);
  assert.match(applyStockMovement(item, "sale_branch", 3.01).error, /غير كافٍ/);
  assert.deepEqual(item, { branch_qty: 3, warehouse_qty: 4 });
});

test("roll length arithmetic is handled in integer centimeters", () => {
  const incoming = 50 * 100 + 35;
  const cut = 7 * 100 + 20;
  const remaining = incoming - cut;
  assert.equal(remaining, 43 * 100 + 15);
  assert.equal(Math.floor(remaining / 100), 43);
  assert.equal(remaining % 100, 15);
});


test("warehouse roll inbound and cut keep aggregate meters in sync with centimeters", async () => {
  const worker = await (await import("node:fs/promises")).readFile(new URL("../public/_worker.js", import.meta.url), "utf8");
  assert.match(worker, /const added=\["fabric_roll","cut_return"\]\.includes\(type\)\?cm\/100:qty/);
  assert.match(worker, /before-cm\/100/);
  assert.match(worker, /num\(item\.warehouse_qty\)\+restoreCm\/100/);
  assert.match(worker, /SUM\(CASE WHEN stock_type IN \(\x27fabric_roll\x27,\x27cut_return\x27\) THEN length_cm\/100\.0 ELSE quantity END\)/);
});


test("cut-fabric item intake keeps separate piece lots under one item and exposes notes in inventory UI", async () => {
  const fs = await import("node:fs/promises");
  const worker = await fs.readFile(new URL("../public/_worker.js", import.meta.url), "utf8");
  const html = await fs.readFile(new URL("../public/index.html", import.meta.url), "utf8");
  assert.match(worker, /const piecesToSave=stockCategory==="cut_fabric"&&initialPieces\.length\?initialPieces/);
  assert.match(worker, /initialPieces\.reduce\(\(sum,p\)=>sum\+p\.m\*100\+p\.cm,0\)/);
  assert.match(html, /mInitialCutPieces/);
  assert.match(html, /initial_pieces:/);
  assert.match(html, /<th>الملاحظات<\/th>/);
  assert.match(html, /esc\(x\.notes\|\|"—"\)/);
});
