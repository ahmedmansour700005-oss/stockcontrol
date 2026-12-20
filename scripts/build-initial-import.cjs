const fs = require("fs");
const zlib = require("zlib");
const payload = JSON.parse(zlib.gunzipSync(fs.readFileSync("scripts/initial-inventory.json.gz.b64","utf8").trim() ? Buffer.from(fs.readFileSync("scripts/initial-inventory.json.gz.b64","utf8").trim(),"base64") : Buffer.alloc(0)).toString("utf8"));
const q = v => "'" + String(v ?? "").replace(/'/g,"''") + "'";
const norm = v => String(v ?? "").normalize("NFKD").replace(/[\u064B-\u065F\u0670\u0640]/g,"").replace(/[أإآٱ]/g,"ا").replace(/ى/g,"ي").replace(/ة/g,"ه").toLowerCase().replace(/[^\p{L}\p{N}]/gu,"");
const crypto = require("crypto");
const items = new Map();
function add(name, stockCategory, category, color, unit) {
  const key = [stockCategory,norm(name),norm(color)].join("|");
  if (!items.has(key)) items.set(key,{name,stockCategory,category,color,unit});
}
for (const x of payload.brandCartelas) add(x.name,"cartelas","كارتلات","","قطعة");
for (const name of payload.fabricNames) add(name,"full_rolls","أقمشة","","متر");
for (const name of payload.showroomCartelas) add(name,"cartelas","كارتلات","","قطعة");
for (const x of payload.coloredFabrics) add(x.name,"full_rolls","أقمشة",x.color,"متر");
const sql = ["BEGIN TRANSACTION;","CREATE TABLE IF NOT EXISTS seed_import_log(marker TEXT PRIMARY KEY, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP);","CREATE TABLE IF NOT EXISTS fabric_catalog(id INTEGER PRIMARY KEY AUTOINCREMENT,name TEXT NOT NULL COLLATE NOCASE,category TEXT NOT NULL,created_by_id INTEGER NOT NULL DEFAULT 0,created_by_name TEXT NOT NULL DEFAULT '',created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,UNIQUE(name,category));"];
for (const x of items.values()) {
  const sku = "SEED-" + crypto.createHash("sha1").update([x.stockCategory,norm(x.name),norm(x.color)].join("|")).digest("hex").slice(0,16).toUpperCase();
  sql.push("INSERT INTO items(sku,name,category,color,unit,branch_qty,warehouse_qty,min_branch_qty,min_warehouse_qty,stock_category) SELECT "+[q(sku),q(x.name),q(x.category),q(x.color),q(x.unit),"0","0","0","0",q(x.stockCategory)].join(",")+" WHERE NOT EXISTS (SELECT 1 FROM items WHERE stock_category="+q(x.stockCategory)+" AND lower(name)=lower("+q(x.name)+") AND lower(color)=lower("+q(x.color)+"));");
}
const showroomNames = new Map();
for (const x of payload.brandCartelas) showroomNames.set(norm(x.name),x.name);
for (const x of payload.showroomCartelas) showroomNames.set(norm(x),x);
for (const name of showroomNames.values()) {
  sql.push("INSERT OR IGNORE INTO fabric_catalog(name,category,created_by_id,created_by_name) VALUES("+q(name)+",'كارتلات',COALESCE((SELECT id FROM users WHERE email='admin@stockcontrol.local' LIMIT 1),(SELECT MIN(id) FROM users),1),'استيراد Excel');");
}
for (const x of payload.brandCartelas) {
  for (const [material,qty] of [["leather",Number(x.leather)||0],["carton",Number(x.carton)||0]]) {
    if (qty <= 0) continue;
    const marker = "SEED-INITIAL-" + crypto.createHash("sha1").update(norm(x.name)+"|"+material).digest("hex").slice(0,18).toUpperCase();
    const itemId = "(SELECT id FROM items WHERE stock_category='cartelas' AND lower(name)=lower("+q(x.name)+") AND color='' ORDER BY id LIMIT 1)";
    sql.push("INSERT OR IGNORE INTO seed_import_log(marker) VALUES("+q(marker)+");");
    sql.push("UPDATE items SET warehouse_qty=warehouse_qty+"+qty+" WHERE id="+itemId+" AND changes()=1;");
    sql.push("INSERT INTO warehouse_lots(item_id,stock_type,cartela_material,permission_no,salesperson,quantity,length_cm,created_by_id,created_by_name) SELECT "+itemId+",'commercial_cartela',"+q(material)+","+q(marker)+",'',"+qty+",0,COALESCE((SELECT id FROM users WHERE email='admin@stockcontrol.local' LIMIT 1),(SELECT MIN(id) FROM users),1),'استيراد Excel' WHERE changes()=1;");
    sql.push("INSERT INTO warehouse_events(lot_id,item_id,event_type,quantity,length_cm,permission_no,salesperson,actor_id,actor_name,note) SELECT id,item_id,'inbound',"+qty+",0,permission_no,'',created_by_id,created_by_name,"+q("رصيد افتتاحي من ملف Excel — "+(material==="leather"?"جلد":"كرتون"))+" FROM warehouse_lots WHERE permission_no="+q(marker)+" AND NOT EXISTS (SELECT 1 FROM warehouse_events WHERE permission_no="+q(marker)+");");
  }
}
sql.push("COMMIT;");
fs.writeFileSync("/tmp/stockcontrol-initial-import.sql",sql.join("\n"));
console.log(JSON.stringify({items:items.size,showroomNames:showroomNames.size,brandCartelas:payload.brandCartelas.length,fabricNames:payload.fabricNames.length,mandouraCartelas:payload.showroomCartelas.length,mandouraFabrics:payload.coloredFabrics.length,sqlStatements:sql.length}));
