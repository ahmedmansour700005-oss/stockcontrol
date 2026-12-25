const DEFAULT_ADMIN_EMAIL = "ahmed.mansour.700005@gmail.com";
const SESSION_COOKIE = "sc_session";
const SESSION_TTL_MS = 14 * 24 * 60 * 60 * 1000;

const VALID_TYPES = new Set([
  "in_warehouse",
  "in_branch",
  "transfer_to_branch",
  "transfer_to_warehouse",
  "sale_branch",
  "sale_warehouse",
  "adjust_branch",
  "adjust_warehouse"
]);

const VALID_ROLES = new Set(["admin", "branch", "warehouse", "showroom", "showroom_returns", "stock_manager"]);
const VALID_SALESPEOPLE = new Set(["عبدالرحمن", "عبدالله", "طارق", "إبراهيم", "محمد", "أحمد"]);

const clean = (v, max = 300) => String(v ?? "").trim().slice(0, max);
function normalizeArabicKey(value) {
  return String(value ?? '').normalize('NFKD').replace(/[\u064B-\u065F\u0670\u0640]/g,'').replace(/[أإآٱ]/g,'ا').replace(/ى/g,'ي').replace(/ة/g,'ه').toLowerCase().replace(/[^\p{L}\p{N}]/gu,'');
}
const num = (v, fallback = 0) => {
  const n = Number(v);
  return Number.isFinite(n) ? Math.round(n * 100) / 100 : fallback;
};

function json(data, status = 200, headers = {}) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store", ...headers }
  });
}

async function sha256Hex(value) {
  const bytes = new TextEncoder().encode(String(value));
  const digest = await crypto.subtle.digest("SHA-256", bytes);
  return [...new Uint8Array(digest)].map(b => b.toString(16).padStart(2, "0")).join("");
}

function randomHex(byteLen = 16) {
  const bytes = crypto.getRandomValues(new Uint8Array(byteLen));
  return [...bytes].map(b => b.toString(16).padStart(2, "0")).join("");
}

const PASSWORD_ITERATIONS = 100000;

function bytesToHex(bytes) {
  return [...new Uint8Array(bytes)].map(b => b.toString(16).padStart(2, "0")).join("");
}

function hexToBytes(hex) {
  if (!/^(?:[0-9a-f]{2})+$/i.test(hex)) return null;
  return new Uint8Array(hex.match(/.{2}/g).map(x => parseInt(x, 16)));
}

async function hashPassword(password) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(String(password)), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt, iterations: PASSWORD_ITERATIONS }, key, 256);
  return `sc2:pbkdf2-sha256:${PASSWORD_ITERATIONS}:${bytesToHex(salt)}:${bytesToHex(bits)}`;
}

async function verifyPassword(password, stored) {
  const parts = String(stored || "").split(":");
  if (parts[0] === "sc1" && parts.length === 3) {
    const candidate = await sha256Hex(`${parts[1]}:${password}`);
    return candidate === parts[2];
  }
  if (parts[0] !== "sc2" || parts[1] !== "pbkdf2-sha256" || parts.length !== 5) return false;
  const iterations = Number(parts[2]);
  const salt = hexToBytes(parts[3]);
  const expected = hexToBytes(parts[4]);
  if (!Number.isInteger(iterations) || iterations < 100000 || iterations > 100000 || !salt || !expected) return false;
  const key = await crypto.subtle.importKey("raw", new TextEncoder().encode(String(password)), "PBKDF2", false, ["deriveBits"]);
  const bits = new Uint8Array(await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt, iterations }, key, expected.length * 8));
  if (bits.length !== expected.length) return false;
  let diff = 0;
  for (let i = 0; i < bits.length; i++) diff |= bits[i] ^ expected[i];
  return diff === 0;
}

function readCookie(request, name) {
  const raw = request.headers.get("cookie") || "";
  for (const part of raw.split(";")) {
    const idx = part.indexOf("=");
    if (idx < 0) continue;
    if (part.slice(0, idx).trim() === name) {
      return decodeURIComponent(part.slice(idx + 1).trim());
    }
  }
  return "";
}

function sessionCookieHeader(token, maxAgeSec, request) {
  const secure = new URL(request.url).protocol === "https:" ? "; Secure" : "";
  return `${SESSION_COOKIE}=${encodeURIComponent(token)}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${maxAgeSec}${secure}`;
}

let schemaReady = false;
export async function ensureSchema(db, env) {
  if (!schemaReady) {
    await db.prepare(
      "CREATE TABLE IF NOT EXISTS users (id INTEGER PRIMARY KEY AUTOINCREMENT, email TEXT NOT NULL UNIQUE, name TEXT NOT NULL, role TEXT NOT NULL CHECK(role IN ('admin','branch','warehouse')), password_hash TEXT NOT NULL, active INTEGER NOT NULL DEFAULT 1, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)"
    ).run();
    await db.prepare("CREATE TABLE IF NOT EXISTS user_security (user_id INTEGER PRIMARY KEY, must_change_password INTEGER NOT NULL DEFAULT 0, assigned_role TEXT NOT NULL DEFAULT '')").run();
    try { await db.prepare("ALTER TABLE user_security ADD COLUMN assigned_role TEXT NOT NULL DEFAULT ''").run(); } catch {}
    const initialWarehouseUsers = [
      ["abdelrahman@stockcontrol.local","عبدالرحمن","sc2:pbkdf2-sha256:100000:6f72ae4b86e0dea0928f8a3141381cae:656ef0fef0568a2ffd3a358506252783870ba8bb0104caf1a992df8e3b469d80"],
      ["amir@stockcontrol.local","أمير","sc2:pbkdf2-sha256:100000:c3168a0ba4d856a6c4906157dccc2d89:bccc5a5c919c1920db5d0ff56b67e064a6e6475f6c2e7fed7bfd353fda61c0b4"],
      ["mahmoud@stockcontrol.local","محمود","sc2:pbkdf2-sha256:100000:de3c23e212baadf9af5c01f94bc7139d:673336f7cbe0627d6d7a91aa5e9ad53afb346bd17f1aac95b5f8e284a488f542"],
      ["mostafa@stockcontrol.local","مصطفى","sc2:pbkdf2-sha256:100000:d8196bef186a1cf6e3cb6bacad732518:dbfb37a1b14574c241fcdd2af8062a2c8035008d52e5797842b635cbb57dc6af"]
    ];
    for (const [email,name,hash] of initialWarehouseUsers) {
      await db.prepare("INSERT OR IGNORE INTO users(email,name,role,password_hash,active) VALUES(?,?,'warehouse',?,1)").bind(email,name,hash).run();
      await db.prepare("INSERT OR IGNORE INTO user_security(user_id,must_change_password) SELECT id,1 FROM users WHERE email=?").bind(email).run();
    }
    await db.prepare("UPDATE user_security SET assigned_role=CASE (SELECT email FROM users WHERE id=user_security.user_id) WHEN 'abdelrahman@stockcontrol.local' THEN 'showroom_returns' WHEN 'amir@stockcontrol.local' THEN 'showroom_returns' WHEN 'mahmoud@stockcontrol.local' THEN 'warehouse' WHEN 'mostafa@stockcontrol.local' THEN 'warehouse' ELSE assigned_role END WHERE user_id IN (SELECT id FROM users WHERE email IN ('abdelrahman@stockcontrol.local','amir@stockcontrol.local','mahmoud@stockcontrol.local','mostafa@stockcontrol.local'))").run();
    await db.prepare("UPDATE user_security SET assigned_role='stock_manager' WHERE assigned_role='' AND user_id IN (SELECT id FROM users WHERE replace(replace(name,'أ','ا'),'إ','ا') IN ('احمد منصور','احمدمنصور'))").run();
    await db.prepare("UPDATE user_security SET assigned_role='showroom_returns' WHERE assigned_role='showroom'").run();
    await db.prepare(
      "CREATE TABLE IF NOT EXISTS sessions (token_hash TEXT PRIMARY KEY, user_id INTEGER NOT NULL, expires_at INTEGER NOT NULL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)"
    ).run();
    try { await db.prepare("ALTER TABLE items ADD COLUMN stock_category TEXT NOT NULL DEFAULT 'full_rolls'").run(); } catch {}
    await db.prepare("UPDATE items SET stock_category='cartelas' WHERE category='كارتلات' AND stock_category='full_rolls'").run();
    await db.prepare("UPDATE items SET stock_category='cut_fabric' WHERE category LIKE '%تقطيع%' AND stock_category='full_rolls'").run();
    await db.prepare("CREATE TABLE IF NOT EXISTS fabric_catalog (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL COLLATE NOCASE, category TEXT NOT NULL, created_by_id INTEGER NOT NULL DEFAULT 0, created_by_name TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, UNIQUE(name, category))").run();
    await db.prepare(
      "CREATE TABLE IF NOT EXISTS items (id INTEGER PRIMARY KEY AUTOINCREMENT, sku TEXT NOT NULL UNIQUE, name TEXT NOT NULL, category TEXT NOT NULL DEFAULT 'ستائر', color TEXT NOT NULL DEFAULT '', unit TEXT NOT NULL DEFAULT 'متر', branch_qty REAL NOT NULL DEFAULT 0, warehouse_qty REAL NOT NULL DEFAULT 0, min_branch_qty REAL NOT NULL DEFAULT 10, min_warehouse_qty REAL NOT NULL DEFAULT 20, cost_price REAL NOT NULL DEFAULT 0, sell_price REAL NOT NULL DEFAULT 0, notes TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)"
    ).run();
    await db.prepare(
      "CREATE TABLE IF NOT EXISTS movements (id INTEGER PRIMARY KEY AUTOINCREMENT, item_id INTEGER NOT NULL, type TEXT NOT NULL, qty REAL NOT NULL, before_branch REAL NOT NULL, after_branch REAL NOT NULL, before_warehouse REAL NOT NULL, after_warehouse REAL NOT NULL, note TEXT NOT NULL DEFAULT '', actor_email TEXT NOT NULL DEFAULT '', actor_name TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)"
    ).run();
    await db.prepare("CREATE TABLE IF NOT EXISTS cartelas (id INTEGER PRIMARY KEY AUTOINCREMENT, code TEXT NOT NULL UNIQUE, title TEXT NOT NULL, category TEXT NOT NULL DEFAULT 'ستائر', linked_sku TEXT NOT NULL DEFAULT '', stand_location TEXT NOT NULL DEFAULT '', colors_count INTEGER NOT NULL DEFAULT 0, status TEXT NOT NULL DEFAULT 'active', notes TEXT NOT NULL DEFAULT '', updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)").run();
    await db.prepare("CREATE TABLE IF NOT EXISTS cartela_loans (id INTEGER PRIMARY KEY AUTOINCREMENT, cartela_id INTEGER NOT NULL, employee_name TEXT NOT NULL, borrowed_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, due_at TEXT NOT NULL DEFAULT '', returned_at TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'borrowed' CHECK(status IN ('borrowed','returned')), notes TEXT NOT NULL DEFAULT '')").run();
    await db.prepare("CREATE TABLE IF NOT EXISTS returns (id INTEGER PRIMARY KEY AUTOINCREMENT, item_id INTEGER NOT NULL, qty REAL NOT NULL, reason TEXT NOT NULL, condition TEXT NOT NULL CHECK(condition IN ('good','inspect','damaged')), status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','approved_restock','approved_damaged','rejected')), invoice_ref TEXT NOT NULL DEFAULT '', created_by_id INTEGER NOT NULL, created_by_name TEXT NOT NULL, reviewed_by_name TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, reviewed_at TEXT NOT NULL DEFAULT '')").run();
    await db.prepare("CREATE TABLE IF NOT EXISTS audit_logs (id INTEGER PRIMARY KEY AUTOINCREMENT, actor_id INTEGER, actor_name TEXT NOT NULL, action TEXT NOT NULL, target_type TEXT NOT NULL, target_id TEXT NOT NULL DEFAULT '', details TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)").run();
    await db.prepare("CREATE TABLE IF NOT EXISTS stocktake_sessions (id INTEGER PRIMARY KEY AUTOINCREMENT,item_id INTEGER NOT NULL,system_qty REAL NOT NULL,counted_qty REAL NOT NULL,variance REAL NOT NULL,reason TEXT NOT NULL,status TEXT NOT NULL DEFAULT 'pending',created_by_id INTEGER NOT NULL,created_by_name TEXT NOT NULL,reviewed_by_name TEXT NOT NULL DEFAULT '',created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,reviewed_at TEXT NOT NULL DEFAULT '')").run();
    await db.prepare("CREATE TABLE IF NOT EXISTS salespeople (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL UNIQUE, active INTEGER NOT NULL DEFAULT 1)").run();
    await db.prepare("CREATE TABLE IF NOT EXISTS warehouse_lots (id INTEGER PRIMARY KEY AUTOINCREMENT, item_id INTEGER NOT NULL, stock_type TEXT NOT NULL, permission_no TEXT NOT NULL, salesperson TEXT NOT NULL, quantity REAL NOT NULL DEFAULT 0, length_cm INTEGER NOT NULL DEFAULT 0, created_by_id INTEGER NOT NULL, created_by_name TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)").run();
    try { await db.prepare("ALTER TABLE warehouse_lots ADD COLUMN cartela_material TEXT NOT NULL DEFAULT ''").run(); } catch {}
    await db.prepare("CREATE TABLE IF NOT EXISTS warehouse_events (id INTEGER PRIMARY KEY AUTOINCREMENT, lot_id INTEGER NOT NULL, item_id INTEGER NOT NULL, event_type TEXT NOT NULL, quantity REAL NOT NULL DEFAULT 0, length_cm INTEGER NOT NULL DEFAULT 0, permission_no TEXT NOT NULL DEFAULT '', salesperson TEXT NOT NULL DEFAULT '', actor_id INTEGER NOT NULL, actor_name TEXT NOT NULL, note TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)").run();
    await db.prepare("CREATE TABLE IF NOT EXISTS warehouse_cartela_loans (id INTEGER PRIMARY KEY AUTOINCREMENT, lot_id INTEGER NOT NULL, item_id INTEGER NOT NULL, quantity INTEGER NOT NULL, salesperson TEXT NOT NULL, permission_no TEXT NOT NULL DEFAULT '', issued_by_id INTEGER NOT NULL, issued_by_name TEXT NOT NULL, issued_date TEXT NOT NULL, returned_by_id INTEGER NOT NULL DEFAULT 0, returned_by_name TEXT NOT NULL DEFAULT '', returned_date TEXT NOT NULL DEFAULT '', status TEXT NOT NULL DEFAULT 'out')").run();
    await db.prepare("CREATE TABLE IF NOT EXISTS showroom_stand_inventory (id INTEGER PRIMARY KEY AUTOINCREMENT, item_name TEXT NOT NULL, cartela_type TEXT NOT NULL, head_color TEXT NOT NULL, stand_no INTEGER NOT NULL, quantity INTEGER NOT NULL DEFAULT 1, updated_by_id INTEGER NOT NULL, updated_by_name TEXT NOT NULL, updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)").run();
    await db.prepare("CREATE TABLE IF NOT EXISTS showroom_push_subscriptions (id INTEGER PRIMARY KEY AUTOINCREMENT,user_id INTEGER NOT NULL,endpoint TEXT NOT NULL UNIQUE,p256dh TEXT NOT NULL,auth TEXT NOT NULL,created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)").run();
    await db.prepare("CREATE TABLE IF NOT EXISTS showroom_notifications (id INTEGER PRIMARY KEY AUTOINCREMENT,user_id INTEGER NOT NULL,stand_item_id INTEGER NOT NULL,title TEXT NOT NULL,body TEXT NOT NULL,created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,read_at TEXT NOT NULL DEFAULT '',resolved_at TEXT NOT NULL DEFAULT '',UNIQUE(user_id,stand_item_id))").run();
    await db.prepare("CREATE TABLE IF NOT EXISTS showroom_stand_types (stand_no INTEGER PRIMARY KEY, stand_type TEXT NOT NULL DEFAULT 'تنجيد', updated_by_name TEXT NOT NULL DEFAULT '', updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)").run();
    for (const [n,t] of [[1,"ستاير خفيف"],[2,"ستاير تقيل"],[3,"حرير"],[4,"حرير"],[5,"تنجيد"],[6,"تنجيد"],[7,"تنجيد"],[8,"تنجيد"],[9,"تنجيد"],[10,"تنجيد"],[11,"كوشن"],[12,"استاند مجمع"]]) await db.prepare("INSERT OR IGNORE INTO showroom_stand_types(stand_no,stand_type) VALUES(?,?)").bind(n,t).run();
    for (const n of ['عبدالرحمن','عبدالله','طارق','إبراهيم','محمد','أحمد']) await db.prepare("INSERT OR IGNORE INTO salespeople(name) VALUES(?)").bind(n).run();
    for (const q of ["ALTER TABLE returns ADD COLUMN color TEXT NOT NULL DEFAULT ''","ALTER TABLE returns ADD COLUMN length_cm INTEGER NOT NULL DEFAULT 0","ALTER TABLE returns ADD COLUMN salesperson TEXT NOT NULL DEFAULT ''","ALTER TABLE returns ADD COLUMN transferred_at TEXT NOT NULL DEFAULT ''","ALTER TABLE returns ADD COLUMN transferred_by_name TEXT NOT NULL DEFAULT ''"]) { try { await db.prepare(q).run(); } catch {} }
    await db.prepare("CREATE TABLE IF NOT EXISTS salespeople (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL UNIQUE, active INTEGER NOT NULL DEFAULT 1)").run();
    await db.prepare("CREATE TABLE IF NOT EXISTS warehouse_lots (id INTEGER PRIMARY KEY AUTOINCREMENT, item_id INTEGER NOT NULL, stock_type TEXT NOT NULL, permission_no TEXT NOT NULL, salesperson TEXT NOT NULL, quantity REAL NOT NULL DEFAULT 0, length_cm INTEGER NOT NULL DEFAULT 0, created_by_id INTEGER NOT NULL, created_by_name TEXT NOT NULL, created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP, updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)").run();
    await db.prepare("CREATE TABLE IF NOT EXISTS warehouse_events (id INTEGER PRIMARY KEY AUTOINCREMENT, lot_id INTEGER NOT NULL, item_id INTEGER NOT NULL, event_type TEXT NOT NULL, quantity REAL NOT NULL DEFAULT 0, length_cm INTEGER NOT NULL DEFAULT 0, permission_no TEXT NOT NULL DEFAULT '', salesperson TEXT NOT NULL DEFAULT '', actor_id INTEGER NOT NULL, actor_name TEXT NOT NULL, note TEXT NOT NULL DEFAULT '', created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)").run();
    await db.prepare("CREATE TABLE IF NOT EXISTS showroom_stand_inventory (id INTEGER PRIMARY KEY AUTOINCREMENT, item_name TEXT NOT NULL, cartela_type TEXT NOT NULL, head_color TEXT NOT NULL, stand_no INTEGER NOT NULL, quantity INTEGER NOT NULL DEFAULT 1, updated_by_id INTEGER NOT NULL, updated_by_name TEXT NOT NULL, updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)").run();
    for (const n of ['عبدالرحمن','عبدالله','طارق','إبراهيم','محمد','أحمد']) await db.prepare("INSERT OR IGNORE INTO salespeople(name) VALUES(?)").bind(n).run();
    for (const q of ["ALTER TABLE returns ADD COLUMN color TEXT NOT NULL DEFAULT ''","ALTER TABLE returns ADD COLUMN length_cm INTEGER NOT NULL DEFAULT 0","ALTER TABLE returns ADD COLUMN salesperson TEXT NOT NULL DEFAULT ''","ALTER TABLE returns ADD COLUMN transferred_at TEXT NOT NULL DEFAULT ''","ALTER TABLE returns ADD COLUMN transferred_by_name TEXT NOT NULL DEFAULT ''"]) { try { await db.prepare(q).run(); } catch {} }
    
    for (const q of [
      "ALTER TABLE movements ADD COLUMN permission_no TEXT NOT NULL DEFAULT ''",
      "ALTER TABLE movements ADD COLUMN salesperson TEXT NOT NULL DEFAULT ''",
      "ALTER TABLE movements ADD COLUMN movement_date TEXT NOT NULL DEFAULT ''",
      "ALTER TABLE returns ADD COLUMN permission_no TEXT NOT NULL DEFAULT ''",
      "ALTER TABLE returns ADD COLUMN movement_date TEXT NOT NULL DEFAULT ''",
      "ALTER TABLE warehouse_lots ADD COLUMN movement_date TEXT NOT NULL DEFAULT ''",
      "ALTER TABLE warehouse_events ADD COLUMN movement_date TEXT NOT NULL DEFAULT ''",
      "ALTER TABLE showroom_stand_inventory ADD COLUMN permission_no TEXT NOT NULL DEFAULT ''",
      "ALTER TABLE showroom_stand_inventory ADD COLUMN salesperson TEXT NOT NULL DEFAULT ''",
      "ALTER TABLE showroom_stand_inventory ADD COLUMN movement_date TEXT NOT NULL DEFAULT ''",
      "ALTER TABLE showroom_stand_inventory ADD COLUMN position_no INTEGER NOT NULL DEFAULT 0",
      "ALTER TABLE showroom_stand_inventory ADD COLUMN status TEXT NOT NULL DEFAULT 'in_stand'",
      "ALTER TABLE showroom_stand_inventory ADD COLUMN borrowed_to TEXT NOT NULL DEFAULT ''",
      "ALTER TABLE showroom_stand_inventory ADD COLUMN out_at TEXT NOT NULL DEFAULT ''",
      "ALTER TABLE showroom_stand_inventory ADD COLUMN returned_at TEXT NOT NULL DEFAULT ''",
      "ALTER TABLE showroom_stand_inventory ADD COLUMN due_at TEXT NOT NULL DEFAULT ''",
      "ALTER TABLE showroom_stand_inventory ADD COLUMN overdue_notified_at TEXT NOT NULL DEFAULT ''"
    ]) { try { await db.prepare(q).run(); } catch {} }
    schemaReady = true;
  }

  const existingAdmin = await db.prepare("SELECT id FROM users WHERE role='admin' LIMIT 1").first();
  if (!existingAdmin) {
    const adminEmail = clean(env?.ADMIN_EMAIL || DEFAULT_ADMIN_EMAIL, 120).toLowerCase();
    // Never create an administrator with a public, hard-coded default password.
    // Provision the first admin only when ADMIN_PASSWORD is configured as a Cloudflare secret.
    const adminPass = String(env?.ADMIN_PASSWORD || "");
    if (adminPass.length >= 12) {
      const passHash = await hashPassword(adminPass);
      await db.prepare("INSERT OR IGNORE INTO users(email, name, role, password_hash, active) VALUES(?, ?, 'admin', ?, 1)")
        .bind(adminEmail, "مدير الاستوك", passHash)
        .run();
    }
  }
}

async function getSessionUser(request, db) {
  const token = readCookie(request, SESSION_COOKIE);
  if (!token) return null;
  const tokenHash = await sha256Hex(token);
  const row = await db.prepare(
    "SELECT u.id, u.email, u.name, COALESCE(NULLIF(us.assigned_role, ''),u.role) AS role, us.must_change_password, u.active, s.expires_at FROM sessions s JOIN users u ON u.id=s.user_id LEFT JOIN user_security us ON us.user_id=u.id WHERE s.token_hash=?"
  ).bind(tokenHash).first();
  if (!row || !row.active || Number(row.expires_at) < Date.now()) {
    if (row) await db.prepare("DELETE FROM sessions WHERE token_hash=?").bind(tokenHash).run();
    return null;
  }
  return { id: Number(row.id), email: row.email, name: row.name, role: row.role, must_change_password: Number(row.must_change_password || 0) === 1 };
}

function movementAllowed(role, type) {
  if (role === "admin") return true;
  if (role === "branch") return ["sale_branch", "in_branch", "transfer_to_branch"].includes(type);
  if (role === "warehouse") return ["in_warehouse", "sale_warehouse", "transfer_to_branch", "transfer_to_warehouse"].includes(type);
  return false;
}

export function applyStockMovement(item, type, qtyInput) {
  const qty = num(qtyInput, NaN);
  if (!VALID_TYPES.has(type)) return { error: "نوع الحركة غير صحيح" };
  if (!Number.isFinite(qty) || qty < 0) return { error: "الكمية يجب أن تكون رقمًا صحيحًا" };
  if (!type.startsWith("adjust_") && qty <= 0) return { error: "الكمية يجب أن تكون أكبر من صفر" };

  let branch = num(item.branch_qty, 0);
  let warehouse = num(item.warehouse_qty, 0);
  const beforeBranch = branch;
  const beforeWarehouse = warehouse;

  if (type === "in_warehouse") warehouse = num(warehouse + qty);
  else if (type === "in_branch") branch = num(branch + qty);
  else if (type === "sale_branch") {
    if (branch < qty) return { error: `رصيد الفرع غير كافٍ (المتاح: ${branch})` };
    branch = num(branch - qty);
  } else if (type === "sale_warehouse") {
    if (warehouse < qty) return { error: `رصيد المخزن غير كافٍ (المتاح: ${warehouse})` };
    warehouse = num(warehouse - qty);
  } else if (type === "transfer_to_branch") {
    if (warehouse < qty) return { error: `رصيد المخزن غير كافٍ للتحويل (المتاح: ${warehouse})` };
    warehouse = num(warehouse - qty);
    branch = num(branch + qty);
  } else if (type === "transfer_to_warehouse") {
    if (branch < qty) return { error: `رصيد الفرع غير كافٍ للإرجاع للمخزن (المتاح: ${branch})` };
    branch = num(branch - qty);
    warehouse = num(warehouse + qty);
  } else if (type === "adjust_branch") {
    branch = num(qty);
  } else if (type === "adjust_warehouse") {
    warehouse = num(qty);
  }

  return {
    beforeBranch,
    afterBranch: branch,
    beforeWarehouse,
    afterWarehouse: warehouse,
    qty
  };
}

export async function handleApiRequest(request, env) {
  const url = new URL(request.url);
  const path = url.pathname;
  const db = env?.DB;
  if (!db) return json({ error: "قاعدة البيانات D1 غير مربوطة" }, 500);

  if (request.method === "GET" && path === "/api/health") {
    await ensureSchema(db, env);
    const count = await db.prepare("SELECT COUNT(*) AS cnt FROM items").first();
    return json({ ok: true, app: "stockcontrol", items: Number(count?.cnt || 0) });
  }

  await ensureSchema(db, env);

  if (request.method === "GET" && path === "/api/me") {
    const user = await getSessionUser(request, db);
    return json({ user });
  }

  if (request.method === "POST" && path === "/api/login") {
    const body = await request.json().catch(() => ({}));
    const identifier = clean(body.username || body.identifier || body.email, 120).toLowerCase();
    const password = String(body.password || "");
    if (!identifier || !password) return json({ error: "أدخل اسم المستخدم وكلمة المرور" }, 400);
    // The administrator signs in with the short username "admin".
    const aliases = {admin:clean(env?.ADMIN_EMAIL || DEFAULT_ADMIN_EMAIL,120).toLowerCase(),abdelrahman:"abdelrahman@stockcontrol.local",amir:"amir@stockcontrol.local",mahmoud:"mahmoud@stockcontrol.local",mostafa:"mostafa@stockcontrol.local"};
    const loginEmail = aliases[identifier] || identifier;
    const user = await db.prepare("SELECT id, email, name, role, password_hash, active FROM users WHERE lower(email)=? OR lower(name)=? OR lower(email) LIKE ? LIMIT 1")
      .bind(loginEmail, identifier, identifier + "@%").first();
    if (!user || !user.active || !await verifyPassword(password, user.password_hash)) {
      return json({ error: "بيانات الدخول غير صحيحة أو الحساب موقوف" }, 401);
    }
    // Upgrade legacy SHA-256 password hashes after a successful login.
    if (String(user.password_hash || "").startsWith("sc1:")) {
      await db.prepare("UPDATE users SET password_hash=? WHERE id=?").bind(await hashPassword(password), user.id).run();
    }
    const passwordSetup = await db.prepare("SELECT must_change_password FROM user_security WHERE user_id=?").bind(user.id).first();
    const token = randomHex(24);
    const tokenHash = await sha256Hex(token);
    const expiresAt = Date.now() + SESSION_TTL_MS;
    await db.prepare("INSERT INTO sessions(token_hash, user_id, expires_at) VALUES(?, ?, ?)").bind(tokenHash, user.id, expiresAt).run();
    return json(
      { ok: true, user: { id: Number(user.id), email: user.email, name: user.name, role: user.role, must_change_password: Number(passwordSetup?.must_change_password || 0) === 1 } },
      200,
      { "set-cookie": sessionCookieHeader(token, Math.floor(SESSION_TTL_MS / 1000), request) }
    );
  }

  if (request.method === "POST" && path === "/api/logout") {
    const token = readCookie(request, SESSION_COOKIE);
    if (token) {
      await db.prepare("DELETE FROM sessions WHERE token_hash=?").bind(await sha256Hex(token)).run();
    }
    return json({ ok: true }, 200, { "set-cookie": sessionCookieHeader("", 0, request) });
  }

  const user = await getSessionUser(request, db);
  if (!user) return json({ error: "يجب تسجيل الدخول أولًا" }, 401);

  // Roles are loaded from the admin-managed user_security.assigned_role field.
  const isFullManager = ["admin","stock_manager"].includes(user.role);
  const showroomPaths = ["/api/showroom","/api/showroom/stands","/api/showroom/stands/save","/api/showroom/stands/remove","/api/showroom/stands/return","/api/showroom/stands/types"];
  const stockPaths = ["/api/warehouse/lots","/api/warehouse/inbound","/api/warehouse/outbound","/api/warehouse/cut","/api/returns","/api/movements/create","/api/items","/api/catalog"];
  const canUseShowroom = ["showroom","showroom_returns"].includes(user.role);
  const canUseReturns = user.role === "showroom_returns";
  if (!isFullManager && showroomPaths.some(p => path === p || path.startsWith(p + "/")) && !canUseShowroom) return json({error:"هذا القسم مخصص لمسؤولي الأستاندات والـShowroom"},403);
  const isSharedCatalogRead = request.method === "GET" && path === "/api/catalog";
  const isReturnsPath = path === "/api/returns" || path.startsWith("/api/returns/");
  const isStockPath = stockPaths.some(p => path === p || path.startsWith(p + "/"));
  if (!isFullManager && isReturnsPath && !canUseReturns) return json({error:"هذا القسم غير متاح لحسابك"},403);
  if (!isFullManager && !isReturnsPath && !isSharedCatalogRead && isStockPath && user.role !== "warehouse") return json({error:"هذا القسم مخصص لمسؤولي المخزون"},403);

  if (request.method === "POST" && path === "/api/change-password") {
    const body = await request.json().catch(() => ({}));
    const currentPassword = String(body.currentPassword || "");
    const newPassword = String(body.newPassword || "");
    if (newPassword.length < 6) return json({ error: "كلمة المرور الجديدة يجب أن تكون 6 أحرف على الأقل" }, 400);
    const row = await db.prepare("SELECT password_hash FROM users WHERE id=?").bind(user.id).first();
    if (!row || !await verifyPassword(currentPassword, row.password_hash)) {
      return json({ error: "كلمة المرور الحالية غير صحيحة" }, 403);
    }
    await db.prepare("UPDATE users SET password_hash=? WHERE id=?").bind(await hashPassword(newPassword), user.id).run();
    await db.prepare("UPDATE user_security SET must_change_password=0 WHERE user_id=?").bind(user.id).run();
    return json({ ok: true });
  }


  if (request.method === "GET" && path === "/api/management/overview") {
    if(!isFullManager)return json({error:"غير مصرح"},403);
    const items=(await db.prepare("SELECT id,sku,name,category,stock_category,branch_qty,warehouse_qty,min_branch_qty,min_warehouse_qty FROM items ORDER BY name").all()).results||[];
    const isCartelaItem=x=>(x.stock_category||(x.category==="كارتلات"?"cartelas":"full_rolls"))==="cartelas";
    const pending=Number((await db.prepare("SELECT COUNT(*) n FROM returns WHERE status='pending'").first())?.n||0);
    const stocktakes=Number((await db.prepare("SELECT COUNT(*) n FROM stocktake_sessions WHERE status='pending'").first())?.n||0);
    const overdue=Number((await db.prepare("SELECT COUNT(*) n FROM cartela_loans WHERE status='borrowed' AND due_at<>'' AND due_at<date('now')").first())?.n||0);
    const out=Number((await db.prepare("SELECT COALESCE(SUM(quantity),0) n FROM warehouse_cartela_loans WHERE status='out'").first())?.n||0);
    const today=Number((await db.prepare("SELECT COUNT(*) n FROM movements WHERE date(created_at)=date('now')").first())?.n||0);
    return json({totals:{items:items.length,branch:items.reduce((s,x)=>s+num(x.branch_qty),0),warehouseFabric:items.filter(x=>!isCartelaItem(x)).reduce((s,x)=>s+num(x.warehouse_qty),0),warehouseCartelas:items.filter(isCartelaItem).reduce((s,x)=>s+num(x.warehouse_qty),0),outCartelas:out,movementsToday:today,pendingReturns:pending,pendingStocktakes:stocktakes,overdueCartelas:overdue},lowStock:items.filter(x=>!isCartelaItem(x)&&num(x.warehouse_qty)<=0)});
  }
  if (request.method === "GET" && path === "/api/stocktake") {
    if(!isFullManager)return json({error:"الجرد متاح للإدارة فقط"},403);
    const sessions=(await db.prepare("SELECT s.*,i.name item_name,i.sku FROM stocktake_sessions s JOIN items i ON i.id=s.item_id ORDER BY s.id DESC LIMIT 300").all()).results||[];
    return json({sessions});
  }
  if (request.method === "POST" && path === "/api/stocktake") {
    if(!isFullManager)return json({error:"الجرد متاح للإدارة فقط"},403);
    const b=await request.json().catch(()=>({})),id=Number(b.item_id||0),count=num(b.counted_qty,NaN),reason=clean(b.reason,300),item=await db.prepare("SELECT * FROM items WHERE id=?").bind(id).first();
    if(!item||!Number.isFinite(count)||count<0||!reason)return json({error:"أكمل الصنف والرصيد الفعلي وسبب الجرد"},400);
    const system=num(item.warehouse_qty),variance=Number((count-system).toFixed(2));
    const r=await db.prepare("INSERT INTO stocktake_sessions(item_id,system_qty,counted_qty,variance,reason,status,created_by_id,created_by_name) VALUES(?,?,?, ?,?,'pending',?,?)").bind(id,system,count,variance,reason,user.id,user.name).run();
    const sid=Number(r.meta?.last_row_id||0);await audit("create","stocktake",sid,"جرد "+item.name+" — النظام "+system+" — الفعلي "+count+" — الفرق "+variance+" — "+reason);
    return json({ok:true,id:sid,variance});
  }
  if (request.method === "POST" && path === "/api/stocktake/review") {
    if(!isFullManager)return json({error:"اعتماد الجرد للإدارة فقط"},403);
    const b=await request.json().catch(()=>({})),id=Number(b.id||0),decision=clean(b.decision,20),note=clean(b.note,300),s=await db.prepare("SELECT * FROM stocktake_sessions WHERE id=? AND status='pending'").bind(id).first();
    if(!s||!["approve","reject"].includes(decision))return json({error:"طلب الجرد غير موجود أو القرار غير صحيح"},400);
    if(decision==="approve"){
      const item=await db.prepare("SELECT * FROM items WHERE id=?").bind(s.item_id).first();if(!item)return json({error:"الصنف غير موجود"},404);
      const before=num(item.warehouse_qty),after=num(s.counted_qty);
      await db.prepare("UPDATE items SET warehouse_qty=?,updated_at=CURRENT_TIMESTAMP WHERE id=?").bind(after,item.id).run();
      await db.prepare("INSERT INTO movements(item_id,type,qty,before_branch,after_branch,before_warehouse,after_warehouse,note,actor_email,actor_name) VALUES(?,'adjust_warehouse',?,?,?,?,?,?,?,?)").bind(item.id,Math.abs(after-before),item.branch_qty,item.branch_qty,before,after,"تسوية جرد #"+id+" — "+s.reason+" "+note,user.email,user.name).run();
    }
    await db.prepare("UPDATE stocktake_sessions SET status=?,reviewed_by_name=?,reviewed_at=CURRENT_TIMESTAMP WHERE id=? AND status='pending'").bind(decision==="approve"?"approved":"rejected",user.name,id).run();
    await audit(decision,"stocktake",id,"مراجعة جرد #"+id+" — "+note);return json({ok:true});
  }
  if (request.method === "GET" && path === "/api/reports/staff") {
    if(!isFullManager)return json({error:"التقارير للإدارة فقط"},403);
    const staff=(await db.prepare("SELECT actor_name name,COUNT(*) movements,SUM(CASE WHEN type IN ('in_warehouse','in_branch') THEN qty ELSE 0 END) inbound,SUM(CASE WHEN type IN ('sale_warehouse','sale_branch','transfer_to_branch','transfer_to_warehouse') THEN qty ELSE 0 END) outbound,MAX(created_at) last_activity FROM movements GROUP BY actor_name ORDER BY movements DESC").all()).results||[];
    const sales=(await db.prepare("SELECT salesperson name,COUNT(*) issued,SUM(quantity) quantity,SUM(CASE WHEN status='out' THEN quantity ELSE 0 END) still_out FROM warehouse_cartela_loans GROUP BY salesperson").all()).results||[];
    return json({staff,sales});
  }
  if (request.method === "GET" && path === "/api/backup") {
    if(user.role!=="admin")return json({error:"النسخة الاحتياطية للأدمن فقط"},403);
    const tables=["items","movements","returns","cartelas","cartela_loans","warehouse_lots","warehouse_events","warehouse_cartela_loans","showroom_stand_inventory","showroom_stand_types","fabric_catalog","salespeople","users","user_security","audit_logs","stocktake_sessions"],data={app:"StockControl",created_at:new Date().toISOString(),tables:{}};
    for(const t of tables){const q=await db.prepare("SELECT * FROM "+t).all();data.tables[t]=q.results||[];}
    await audit("backup","database",0,"إنشاء نسخة JSON");return json(data,200,{"content-disposition":'attachment; filename="stockcontrol-backup.json"'});
  }

  if (request.method === "GET" && path === "/api/dashboard") {
    const items = (await db.prepare("SELECT * FROM items ORDER BY updated_at DESC, id DESC").all()).results || [];
    const movements = (await db.prepare(
      "SELECT m.*, i.name AS item_name, i.sku AS item_sku, i.unit AS item_unit, i.color AS item_color FROM movements m LEFT JOIN items i ON i.id=m.item_id ORDER BY m.id DESC LIMIT 120"
    ).all()).results || [];
    const users = isFullManager
      ? (await db.prepare("SELECT u.id,u.email,u.name,COALESCE(NULLIF(us.assigned_role, ''),u.role) AS role,u.active,u.created_at FROM users u LEFT JOIN user_security us ON us.user_id=u.id ORDER BY u.id ASC").all()).results || []
      : [];
    const summary = {
      totalItems: items.length,
      branchTotalQty: num(items.reduce((s, x) => s + num(x.branch_qty, 0), 0)),
      warehouseTotalQty: num(items.reduce((s, x) => s + num(x.warehouse_qty, 0), 0)),
      warehouseFabricTotalQty: num(items.filter(x => (x.stock_category || (x.category === "كارتلات" ? "cartelas" : "full_rolls")) !== "cartelas").reduce((s, x) => s + num(x.warehouse_qty, 0), 0)),
      warehouseCartelaTotalQty: num(items.filter(x => (x.stock_category || (x.category === "كارتلات" ? "cartelas" : "full_rolls")) === "cartelas").reduce((s, x) => s + num(x.warehouse_qty, 0), 0)),
      lowWarehouseCount: items.filter(x => (x.stock_category || (x.category === "كارتلات" ? "cartelas" : "full_rolls")) !== "cartelas" && num(x.warehouse_qty, 0) <= num(x.min_warehouse_qty, 0)).length
    };
    if (user.role === "showroom") return json({user, summary:{totalCartelas:0}, items:[], movements:[], users:[]});
    return json({ user, summary, items, movements, users });
  }


  if (request.method === "GET" && path === "/api/catalog") {
    const rows = (await db.prepare("SELECT id,name,category,created_at FROM fabric_catalog ORDER BY category,name").all()).results || [];
    return json({ catalog: rows });
  }

  if (request.method === "POST" && path === "/api/catalog/save") {
    if (!["admin","warehouse"].includes(user.role)) return json({ error: "غير مصرح بإضافة أسماء للكتالوج" }, 403);
    const body = await request.json().catch(() => ({}));
    const name = clean(body.name, 160);
    const category = clean(body.category, 40);
    if (!name || !["تنجيد","ستاير","كارتلات"].includes(category)) return json({ error: "اكتب اسم الصنف واختر تصنيفه" }, 400);
    try {
      await db.prepare("INSERT INTO fabric_catalog(name,category,created_by_id,created_by_name) VALUES(?,?,?,?)").bind(name,category,user.id,user.name).run();
      return json({ ok: true, created: 1 });
    } catch {
      return json({ ok: true, created: 0, duplicate: true, message: "الصنف موجود بالفعل في الكتالوج" });
    }
  }

  if (request.method === "POST" && path === "/api/catalog/import") {
    if (!isFullManager) return json({ error: "استيراد الكتالوج متاح للإدارة فقط" }, 403);
    const body = await request.json().catch(() => ({}));
    const category = clean(body.category, 40);
    const rows = Array.isArray(body.rows) ? body.rows.slice(0, 5000) : [];
    if (!["تنجيد","ستاير","كارتلات"].includes(category)) return json({ error: "اختر تصنيفًا صحيحًا" }, 400);
    let created=0, skipped=0;
    for (const row of rows) {
      const name = clean(typeof row === "string" ? row : (row.name || row["اسم القماش"] || row["اسم الصنف"] || row["الاسم"] || row.Name),160);
      if (!name) { skipped++; continue; }
      const result = await db.prepare("INSERT OR IGNORE INTO fabric_catalog(name,category,created_by_id,created_by_name) VALUES(?,?,?,?)").bind(name,category,user.id,user.name).run();
      if (Number(result.meta?.changes || 0)) created++; else skipped++;
    }
    return json({ ok:true, created, skipped });
  }

  if (request.method === "POST" && path === "/api/items/save") {
    if (!["admin","warehouse","stock_manager"].includes(user.role)) return json({ error: "مسؤولو المخزون أو الأدمن فقط يمكنهم إضافة وتعديل الأصناف" }, 403);
    const body = await request.json().catch(() => ({}));
    const id = Number(body.id || 0);
    let sku = clean(body.sku, 60).toUpperCase();
    if (!sku) sku = `SKU-${Date.now()}-${randomHex(2).toUpperCase()}`;
    const name = clean(body.name, 160);
    const category = clean(body.category || "ستائر", 60) || "ستائر";
    const stockCategory = clean(body.stock_category || "full_rolls", 30);
    if (!["full_rolls","cartelas","cut_fabric"].includes(stockCategory)) return json({error:"اختر فئة مخزون صحيحة"},400);
    const color = clean(body.color, 60);
    const unit = clean(body.unit || "متر", 30) || "متر";
    const branchQty = Math.max(0, num(body.branch_qty, 0));
    const initialLengthM = Math.floor(Math.max(0, num(body.initial_length_m, 0)));
    const initialLengthCm = Math.floor(Math.max(0, num(body.initial_length_cm, 0)));
    if (initialLengthCm > 99) return json({ error: "السنتيمترات يجب أن تكون من 0 إلى 99" }, 400);
    const initialPieces = stockCategory==="cut_fabric" && Array.isArray(body.initial_pieces) ? body.initial_pieces.map(p=>({m:Math.floor(Math.max(0,num(p?.length_m,0))),cm:Math.floor(Math.max(0,num(p?.length_cm,0)))})).filter(p=>p.m*100+p.cm>0) : [];
    if(initialPieces.some(p=>p.cm>99)) return json({error:"سنتيمترات كل قطعة يجب أن تكون من 0 إلى 99"},400);
    const initialLengthTotalCm = stockCategory==="cut_fabric" && Array.isArray(body.initial_pieces) ? initialPieces.reduce((sum,p)=>sum+p.m*100+p.cm,0) : initialLengthM * 100 + initialLengthCm;
    const hasInitialLength = body.initial_length_m !== undefined || body.initial_length_cm !== undefined || (stockCategory==="cut_fabric" && Array.isArray(body.initial_pieces));
    const warehouseQty = ["full_rolls","cut_fabric"].includes(stockCategory) ? (hasInitialLength ? initialLengthTotalCm / 100 : Math.max(0,num(body.warehouse_qty,0))) : Math.max(0,num(body.initial_quantity,body.warehouse_qty||0));
    const minBranch = Math.max(0, num(body.min_branch_qty, 10));
    const minWarehouse = Math.max(0, num(body.min_warehouse_qty, 20));
    const costPrice = Math.max(0, num(body.cost_price, 0));
    const sellPrice = Math.max(0, num(body.sell_price, 0));
    const notes = clean(body.notes, 400);

    if (!name) return json({ error: "أدخل اسم الصنف" }, 400);

    if (id > 0) {
      const existing = await db.prepare("SELECT * FROM items WHERE id=?").bind(id).first();
      if (!existing) return json({ error: "الصنف غير موجود" }, 404);
      try {
        await db.prepare(
          "UPDATE items SET sku=?, name=?, category=?, stock_category=?, color=?, unit=?, min_branch_qty=?, min_warehouse_qty=?, cost_price=?, sell_price=?, notes=?, updated_at=CURRENT_TIMESTAMP WHERE id=?"
        ).bind(sku, name, category, stockCategory, color, unit, minBranch, minWarehouse, costPrice, sellPrice, notes, id).run();
      } catch {
        return json({ error: "كود الصنف (SKU) مستخدم لصنف آخر" }, 409);
      }
      return json({ ok: true, id });
    }

    const candidates=(await db.prepare('SELECT * FROM items WHERE stock_category=?').bind(stockCategory).all()).results||[];
    const keyName=normalizeArabicKey(name), keyColor=normalizeArabicKey(color), keyCategory=normalizeArabicKey(category);
    const duplicate=candidates.find(x=>Number(x.id)!==id&&normalizeArabicKey(x.name)===keyName&&normalizeArabicKey(x.color)===keyColor&&normalizeArabicKey(x.category)===keyCategory);
    if(!id&&duplicate){
      const addQty=["full_rolls","cut_fabric"].includes(stockCategory)?initialLengthTotalCm/100:Math.max(0,num(body.initial_quantity,0));
      if(!["full_rolls","cut_fabric"].includes(stockCategory)&&addQty>0){
        const lotType=stockCategory==="cartelas"?"commercial_cartela":"cut_return";
        const lr=await db.prepare("INSERT INTO warehouse_lots(item_id,stock_type,permission_no,salesperson,quantity,length_cm,created_by_id,created_by_name) VALUES(?,?,'إضافة على صنف موجود','',?,0,?,?)").bind(duplicate.id,lotType,addQty,user.id,user.name).run();
        const lotId=Number(lr.meta?.last_row_id||0);
        await db.prepare("INSERT INTO warehouse_events(lot_id,item_id,event_type,quantity,length_cm,permission_no,salesperson,actor_id,actor_name,note) VALUES(?,?,'inbound',?,0,'إضافة على صنف موجود','',?,?,?)").bind(lotId,duplicate.id,addQty,user.id,user.name,"زيادة رصيد على الصنف الموجود").run();
      }
      if(["full_rolls","cut_fabric"].includes(stockCategory)&&initialLengthTotalCm>0){
        const piecesToSave=stockCategory==="cut_fabric"&&initialPieces.length?initialPieces:[{m:0,cm:initialLengthTotalCm}];
        for(const piece of piecesToSave){
          const pieceCm=piece.m*100+piece.cm;
          const lr=await db.prepare("INSERT INTO warehouse_lots(item_id,stock_type,permission_no,salesperson,quantity,length_cm,created_by_id,created_by_name) VALUES(?,?,'إضافة على صنف موجود','',0,?,?,?)").bind(duplicate.id,stockCategory==="cut_fabric"?"cut_return":"fabric_roll",pieceCm,user.id,user.name).run();
          const lotId=Number(lr.meta?.last_row_id||0);
          await db.prepare("INSERT INTO warehouse_events(lot_id,item_id,event_type,quantity,length_cm,permission_no,salesperson,actor_id,actor_name,note) VALUES(?,?,'inbound',0,?,'إضافة على صنف موجود','',?,?,?)").bind(lotId,duplicate.id,pieceCm,user.id,user.name,"إضافة قطعة جديدة للصنف الموجود").run();
        }
      }
      if(addQty>0){
        const before=num(duplicate.warehouse_qty),after=Number((before+addQty).toFixed(2));
        await db.prepare('UPDATE items SET warehouse_qty=?,updated_at=CURRENT_TIMESTAMP WHERE id=?').bind(after,duplicate.id).run();
        await db.prepare("INSERT INTO movements(item_id,type,qty,before_branch,after_branch,before_warehouse,after_warehouse,note,actor_email,actor_name) VALUES(?,'in_warehouse',?, ?, ?, ?, ?, 'زيادة رصيد على صنف موجود', ?, ?)").bind(duplicate.id,addQty,duplicate.branch_qty,duplicate.branch_qty,before,after,user.email,user.name).run();
      }
      return json({ok:true,id:Number(duplicate.id),merged:true,message:'الصنف موجود بالفعل؛ تمت إضافة الكمية إلى رصيده'});
    }

    try {
      const res = await db.prepare(
        "INSERT INTO items(sku, name, category, stock_category, color, unit, branch_qty, warehouse_qty, min_branch_qty, min_warehouse_qty, cost_price, sell_price, notes) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)"
      ).bind(sku, name, category, stockCategory, color, unit, branchQty, warehouseQty, minBranch, minWarehouse, costPrice, sellPrice, notes).run();
      const newId = Number(res.meta?.last_row_id || 0);
      if (newId) { const catalogCategory = category === "قماش تنجيد" || category === "تنجيد" ? "تنجيد" : category === "كارتلات" ? "كارتلات" : "ستاير"; await db.prepare("INSERT OR IGNORE INTO fabric_catalog(name,category,created_by_id,created_by_name) VALUES(?,?,?,?)").bind(name,catalogCategory,user.id,user.name).run(); }
      if (newId && !["full_rolls","cut_fabric"].includes(stockCategory) && warehouseQty > 0) {
        const lotType=stockCategory==="cartelas"?"commercial_cartela":"cut_return";
        const lotResult=await db.prepare("INSERT INTO warehouse_lots(item_id,stock_type,permission_no,salesperson,quantity,length_cm,created_by_id,created_by_name) VALUES(?,?,'رصيد افتتاحي','',?,0,?,?)").bind(newId,lotType,warehouseQty,user.id,user.name).run();
        const lotId=Number(lotResult.meta?.last_row_id||0);
        await db.prepare("INSERT INTO warehouse_events(lot_id,item_id,event_type,quantity,length_cm,permission_no,salesperson,actor_id,actor_name,note) VALUES(?,?,'inbound',?,0,'رصيد افتتاحي','',?,?,?)").bind(lotId,newId,warehouseQty,user.id,user.name,"رصيد افتتاحي عند إنشاء الصنف").run();
      }
      if (newId && initialLengthTotalCm > 0) {
        const piecesToSave=stockCategory==="cut_fabric"&&initialPieces.length?initialPieces:[{m:0,cm:initialLengthTotalCm}];
        for(const piece of piecesToSave){
          const pieceCm=piece.m*100+piece.cm;
          const lotResult = await db.prepare(
            "INSERT INTO warehouse_lots(item_id,stock_type,permission_no,salesperson,quantity,length_cm,created_by_id,created_by_name) VALUES(?,?,'رصيد افتتاحي','',0,?,?,?)"
          ).bind(newId, stockCategory==="cut_fabric"?"cut_return":"fabric_roll", pieceCm, user.id, user.name).run();
          const lotId = Number(lotResult.meta?.last_row_id || 0);
          await db.prepare(
            "INSERT INTO warehouse_events(lot_id,item_id,event_type,quantity,length_cm,permission_no,salesperson,actor_id,actor_name,note) VALUES(?,?,'inbound',0,?,'رصيد افتتاحي','',?,?,?)"
          ).bind(lotId,newId,pieceCm,user.id,user.name,stockCategory==="cut_fabric"?"إضافة قطعة تقطيع عند إنشاء الصنف":"رصيد افتتاحي عند إنشاء الصنف").run();
        }
      }
      if (newId && (branchQty > 0 || warehouseQty > 0)) {
        await db.prepare(
          "INSERT INTO movements(item_id, type, qty, before_branch, after_branch, before_warehouse, after_warehouse, note, actor_email, actor_name) VALUES(?, 'in_warehouse', ?, 0, ?, 0, ?, 'رصيد افتتاحي', ?, ?)"
        ).bind(newId, num(branchQty + warehouseQty), branchQty, warehouseQty, user.email, user.name).run();
      }
      return json({ ok: true, id: newId });
    } catch {
      return json({ error: "كود الصنف (SKU) موجود بالفعل" }, 409);
    }
  }

  if (request.method === "POST" && path === "/api/items/adjust-warehouse") {
    if (!["admin","stock_manager","warehouse"].includes(user.role)) return json({error:"تعديل رصيد المخزن غير متاح لحسابك"},403);
    const body=await request.json().catch(()=>({}));
    const itemId=Number(body.item_id||0), quantity=num(body.quantity,NaN), reason=clean(body.reason,300);
    if(!itemId||!Number.isFinite(quantity)||quantity<0||!reason)return json({error:"أدخل الرصيد الصحيح وسبب التسوية"},400);
    const item=await db.prepare("SELECT * FROM items WHERE id=?").bind(itemId).first();
    if(!item)return json({error:"الصنف غير موجود"},404);
    const before=num(item.warehouse_qty), calc=applyStockMovement(item,"adjust_warehouse",quantity);
    if(calc.error)return json({error:calc.error},400);
    await db.prepare("UPDATE items SET warehouse_qty=?,updated_at=CURRENT_TIMESTAMP WHERE id=?").bind(quantity,itemId).run();
    await db.prepare("INSERT INTO movements(item_id,type,qty,before_branch,after_branch,before_warehouse,after_warehouse,note,actor_email,actor_name,permission_no,salesperson,movement_date) VALUES(?,'adjust_warehouse',?,?,?,?,?,?,?,?,?,?,date('now'))").bind(itemId,Math.abs(quantity-before),item.branch_qty,item.branch_qty,before,quantity,"تسوية رصيد مخزن: "+reason,user.email,user.name,"تسوية رصيد","").run();
    await audit("adjust","warehouse_balance",itemId,"تعديل رصيد "+item.name+" من "+before+" إلى "+quantity+"؛ "+reason);
    return json({ok:true,warehouse_qty:quantity});
  }

  if (request.method === "POST" && path === "/api/items/delete") {
    if (!isFullManager) return json({ error: "الحذف متاح للإدارة فقط" }, 403);
    const body = await request.json().catch(() => ({}));
    const id = Number(body.id || 0), reason=clean(body.reason,300);
    if (!id || !reason) return json({ error: "حدد الصنف وسبب الحذف" }, 400);
    const item=await db.prepare("SELECT * FROM items WHERE id=?").bind(id).first();
    if(!item)return json({error:"الصنف غير موجود"},404);
    if(num(item.branch_qty)!==0||num(item.warehouse_qty)!==0)return json({error:"لا يمكن حذف صنف له رصيد. صفّر الرصيد أو عالج الأذون المرتبطة أولًا."},409);
    const lot=await db.prepare("SELECT id FROM warehouse_lots WHERE item_id=? LIMIT 1").bind(id).first();
    const ret=await db.prepare("SELECT id FROM returns WHERE item_id=? LIMIT 1").bind(id).first();
    if(lot||ret)return json({error:"لا يمكن حذف الصنف لوجود دفعات مخزن أو مرتجعات مرتبطة به."},409);
    await db.prepare("DELETE FROM movements WHERE item_id=?").bind(id).run();
    const res = await db.prepare("DELETE FROM items WHERE id=?").bind(id).run();
    await db.prepare("INSERT INTO audit_logs(actor_id,actor_name,action,target_type,target_id,details) VALUES(?,?,?,?,?,?)").bind(user.id,user.name,"delete","item",String(id),"حذف الصنف "+item.name+" ("+item.sku+") — "+reason).run();
    return json({ ok: true, deleted: Number(res.meta?.changes || 0) });
  }

  if (request.method === "POST" && path === "/api/items/import") {
    if (!isFullManager) return json({ error: "الاستيراد متاح للأدمن ومدير الاستوك فقط" }, 403);
    const body = await request.json().catch(() => ({}));
    const rows = Array.isArray(body.rows) ? body.rows.slice(0, 5000) : [];
    const stockCategory = clean(body.stock_category || '', 30);
    if (!['full_rolls','cartelas','cut_fabric'].includes(stockCategory)) return json({error:'اختر فئة المخزون قبل الاستيراد'},400);
    if (!rows.length) return json({error:'الملف لا يحتوي على صفوف بيانات'},400);
    let created = 0, updated = 0, quantitiesAdded = 0, skipped = 0;
    const norm = v => normalizeArabicKey(v);
    const readQty = v => { const raw=String(v??'').replace(/[٬,]/g,'').replace(/[٠-٩]/g,d=>String('٠١٢٣٤٥٦٧٨٩'.indexOf(d))).trim(); const n=Number(raw); return Number.isFinite(n)&&n>0?n:0; };
    for (const r of rows) {
      const name = clean(r.name || r["اسم الكارتلة"] || r["اسم الكارتلات"] || r["اسم الصنف"] || r["الاسم"] || r["اسم القماش"],160);
      if (!name) { skipped++; continue; }
      const category = clean(r.category || r.product_category || (stockCategory==='cartelas'?'كارتلات':stockCategory==='cut_fabric'?'قماش تقطيع':'ستائر'),60);
      const color = clean(r.color || r["اللون"],60);
      const unit = clean(r.unit || (stockCategory==='cartelas'?'قطعة': 'متر'),30);
      const qty = readQty(r.quantity ?? r.qty ?? r.warehouse_qty ?? r.count ?? r["العدد"] ?? r["الكمية"] ?? r["عدد الكارتلات"] ?? r["الرصيد"]);
      const sku = clean(r.sku || r.code || r["الكود"],60).toUpperCase();
      let stockType = clean(r.stock_type || r.type || r["نوع الكارتلة"] || r["النوع"] || '',40);
      if (stockCategory==='cartelas') {
        const t=norm(stockType);
        stockType = /استهلاكي|consumer/.test(t) ? 'consumer_cartela' : 'commercial_cartela';
      } else if (stockCategory==='cut_fabric') stockType='cut_return';
      else stockType='fabric_roll';
      let existing = sku ? await db.prepare("SELECT * FROM items WHERE sku=?").bind(sku).first() : null;
      if (!existing) {
        const candidates=(await db.prepare("SELECT * FROM items WHERE stock_category=?").bind(stockCategory).all()).results||[];
        existing=candidates.find(x=>norm(x.name)===norm(name)&&norm(x.color)===norm(color)&&norm(x.category)===norm(category))||null;
      }
      let itemId, itemSku;
      if (existing) {
        itemId=Number(existing.id); itemSku=existing.sku;
        await db.prepare("UPDATE items SET name=?,category=?,stock_category=?,color=?,unit=?,updated_at=CURRENT_TIMESTAMP WHERE id=?").bind(name,category,stockCategory,color,unit,itemId).run();
        updated++;
      } else {
        itemSku=sku || (stockCategory==='cartelas'?'CRT-':'IMP-')+Date.now().toString(36).toUpperCase()+randomHex(3).toUpperCase();
        const ins=await db.prepare("INSERT INTO items(sku,name,category,stock_category,color,unit,branch_qty,warehouse_qty,min_branch_qty,min_warehouse_qty) VALUES(?,?,?,?,?,?,0,0,0,0)").bind(itemSku,name,category,stockCategory,color,unit).run();
        itemId=Number(ins.meta?.last_row_id||0); created++;
      }
      if (stockCategory==='cartelas' && (r.leather_quantity !== undefined || r.carton_quantity !== undefined)) {
        for (const material of [{key:"leather",label:"جلد",qty:readQty(r.leather_quantity)},{key:"carton",label:"كرتون",qty:readQty(r.carton_quantity)}]) {
          const marker="استيراد Excel - "+material.label;
          const prior=await db.prepare("SELECT * FROM warehouse_lots WHERE item_id=? AND stock_type='commercial_cartela' AND permission_no=? ORDER BY id LIMIT 1").bind(itemId,marker).first();
          const before=prior?num(prior.quantity):0;
          const delta=Number((material.qty-before).toFixed(2));
          if(prior) {
            if(delta!==0) await db.prepare("UPDATE warehouse_lots SET quantity=?,cartela_material=?,updated_at=CURRENT_TIMESTAMP WHERE id=?").bind(material.qty,material.key,prior.id).run();
          } else if(material.qty>0) {
            await db.prepare("INSERT INTO warehouse_lots(item_id,stock_type,cartela_material,permission_no,salesperson,quantity,length_cm,created_by_id,created_by_name) VALUES(?,'commercial_cartela',?,?, '',?,0,?,?)").bind(itemId,material.key,marker,material.qty,user.id,user.name).run();
          }
          if(delta!==0) {
            await db.prepare("UPDATE items SET warehouse_qty=MAX(0,warehouse_qty+?),updated_at=CURRENT_TIMESTAMP WHERE id=?").bind(delta,itemId).run();
            let lotId=prior?Number(prior.id):0;
            if(!lotId) { const found=await db.prepare("SELECT id FROM warehouse_lots WHERE item_id=? AND permission_no=? ORDER BY id DESC LIMIT 1").bind(itemId,marker).first(); lotId=Number(found?found.id:0); }
            if(lotId) await db.prepare("INSERT INTO warehouse_events(lot_id,item_id,event_type,quantity,length_cm,permission_no,salesperson,actor_id,actor_name,note) VALUES(?,?,?, ?,0,?,'',?,?,?)").bind(lotId,itemId,delta>0?"inbound":"outbound",Math.abs(delta),marker,user.id,user.name,"تسوية استيراد Excel — "+material.label).run();
          }
        }
        quantitiesAdded++;
      } else if (qty>0) {
        if (stockCategory==='full_rolls') {
          const lengthCm=Math.round(qty*100);
          const lot=await db.prepare("INSERT INTO warehouse_lots(item_id,stock_type,permission_no,salesperson,quantity,length_cm,created_by_id,created_by_name) VALUES(?,'fabric_roll','استيراد Excel','',0,?,?,?)").bind(itemId,lengthCm,user.id,user.name).run();
          const lotId=Number(lot.meta?.last_row_id||0);
          await db.prepare("INSERT INTO warehouse_events(lot_id,item_id,event_type,quantity,length_cm,permission_no,salesperson,actor_id,actor_name,note) VALUES(?,?,'inbound',0,?,'استيراد Excel','',?,?,?)").bind(lotId,itemId,lengthCm,user.id,user.name,'رصيد مستورد من ملف Excel').run();
          await db.prepare("UPDATE items SET warehouse_qty=warehouse_qty+?,updated_at=CURRENT_TIMESTAMP WHERE id=?").bind(lengthCm/100,itemId).run();
        } else {
          const lot=await db.prepare("INSERT INTO warehouse_lots(item_id,stock_type,permission_no,salesperson,quantity,length_cm,created_by_id,created_by_name) VALUES(?,?,'استيراد Excel','',?,0,?,?)").bind(itemId,stockType,qty,user.id,user.name).run();
          const lotId=Number(lot.meta?.last_row_id||0);
          await db.prepare("INSERT INTO warehouse_events(lot_id,item_id,event_type,quantity,length_cm,permission_no,salesperson,actor_id,actor_name,note) VALUES(?,?,'inbound',?,0,'استيراد Excel','',?,?,?)").bind(lotId,itemId,qty,user.id,user.name,'رصيد مستورد من ملف Excel').run();
          await db.prepare("UPDATE items SET warehouse_qty=warehouse_qty+?,updated_at=CURRENT_TIMESTAMP WHERE id=?").bind(qty,itemId).run();
        }
        quantitiesAdded++;
      }
      const catName=stockCategory==='cartelas'?'كارتلات':stockCategory==='cut_fabric'?'تنجيد':'ستاير';
      await db.prepare("INSERT OR IGNORE INTO fabric_catalog(name,category,created_by_id,created_by_name) VALUES(?,?,?,?)").bind(name,catName,user.id,user.name).run();
    }
    return json({ ok:true, created, updated, quantitiesAdded, skipped, processed:rows.length });
  }

  if (request.method === "POST" && path === "/api/movements/create") {
    const body = await request.json().catch(() => ({}));
    const itemId = Number(body.item_id || 0);
    const type = clean(body.type, 40);
    const note = clean(body.note, 300);
    const permit=clean(body.permission_no,80), salesperson=clean(body.salesperson,100), movementDate=clean(body.movement_date,10);
    if (!movementAllowed(user.role, type)) return json({ error: "ليست لديك صلاحية تنفيذ هذه الحركة" }, 403);
    if(!permit || !VALID_SALESPEOPLE.has(salesperson) || !/^\d{4}-\d{2}-\d{2}$/.test(movementDate)) return json({error:"رقم الإذن والسيلز والتاريخ حقول إلزامية"},400);
    const item = await db.prepare("SELECT * FROM items WHERE id=?").bind(itemId).first();
    if (!item) return json({ error: "الصنف غير موجود" }, 404);

    const calc = applyStockMovement(item, type, body.qty);
    if (calc.error) return json({ error: calc.error }, 400);

    await db.prepare(
      "UPDATE items SET branch_qty=?, warehouse_qty=?, updated_at=CURRENT_TIMESTAMP WHERE id=?"
    ).bind(calc.afterBranch, calc.afterWarehouse, itemId).run();

    await db.prepare(
      "INSERT INTO movements(item_id, type, qty, before_branch, after_branch, before_warehouse, after_warehouse, note, actor_email, actor_name, permission_no, salesperson, movement_date) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)"
    ).bind(itemId, type, calc.qty, calc.beforeBranch, calc.afterBranch, calc.beforeWarehouse, calc.afterWarehouse, note, user.email, user.name, permit, salesperson, movementDate).run();

    return json({
      ok: true,
      branch_qty: calc.afterBranch,
      warehouse_qty: calc.afterWarehouse
    });
  }

  const audit = async (action, targetType, targetId, details = "") => {
    await db.prepare("INSERT INTO audit_logs(actor_id, actor_name, action, target_type, target_id, details) VALUES(?,?,?,?,?,?)")
      .bind(user.id, user.name, action, targetType, String(targetId ?? ""), clean(details, 1000)).run();
  };

  if (request.method === "POST" && path === "/api/admin/edit-movement") {
    if (!["admin","stock_manager","warehouse"].includes(user.role)) return json({error:"تعديل الحركات متاح لموظفي المخزون والإدارة فقط"},403);
    const b=await request.json().catch(()=>({}));
    const id=Number(b.id||0), qty=num(b.qty,NaN), permit=clean(b.permission_no,80), salesperson=clean(b.salesperson,100), movementDate=clean(b.movement_date,10), note=clean(b.note,300), reason=clean(b.reason,300);
    if(!id||!Number.isFinite(qty)||qty<0||!permit||!VALID_SALESPEOPLE.has(salesperson)||!/^\d{4}-\d{2}-\d{2}$/.test(movementDate)||!reason) return json({error:"راجع الكمية ورقم الإذن والسيلز والتاريخ وسبب التعديل"},400);
    const m=await db.prepare("SELECT * FROM movements WHERE id=?").bind(id).first();
    if(!m)return json({error:"الحركة غير موجودة"},404);
    const linked=await db.prepare("SELECT id FROM warehouse_events WHERE item_id=? AND permission_no=? LIMIT 1").bind(m.item_id,m.permission_no||"").first();
    if(linked)return json({error:"هذه الحركة مرتبطة بإذن مخزن؛ عدّل الإذن من سجل حركات المخزن حتى لا يختلف رصيد الدفعات."},409);
    const item=await db.prepare("SELECT * FROM items WHERE id=?").bind(m.item_id).first();
    if(!item)return json({error:"الصنف المرتبط بالحركة غير موجود"},404);
    const calc=applyStockMovement({branch_qty:m.before_branch,warehouse_qty:m.before_warehouse},m.type,qty);
    if(calc.error)return json({error:calc.error},400);
    const branchShift=num(calc.afterBranch)-num(m.after_branch), warehouseShift=num(calc.afterWarehouse)-num(m.after_warehouse);
    const later=(await db.prepare("SELECT id,before_branch,after_branch,before_warehouse,after_warehouse FROM movements WHERE item_id=? AND id>? ORDER BY id").bind(m.item_id,id).all()).results||[];
    for(const x of later){
      if(num(x.before_branch)+branchShift < -0.0001 || num(x.after_branch)+branchShift < -0.0001 || num(x.before_warehouse)+warehouseShift < -0.0001 || num(x.after_warehouse)+warehouseShift < -0.0001)
        return json({error:"لا يمكن تعديل الحركة لأن ذلك سيجعل رصيدًا في حركة لاحقة بالسالب. صحّح الحركات الأحدث أولًا."},409);
    }
    const nextBranch=num(item.branch_qty)+branchShift, nextWarehouse=num(item.warehouse_qty)+warehouseShift;
    if(nextBranch < -0.0001 || nextWarehouse < -0.0001)return json({error:"التعديل سيجعل الرصيد الحالي بالسالب"},409);
    await db.prepare("UPDATE items SET branch_qty=?,warehouse_qty=?,updated_at=CURRENT_TIMESTAMP WHERE id=?").bind(Math.max(0,nextBranch),Math.max(0,nextWarehouse),item.id).run();
    await db.prepare("UPDATE movements SET qty=?,after_branch=?,after_warehouse=?,permission_no=?,salesperson=?,movement_date=?,note=? WHERE id=?").bind(calc.qty,calc.afterBranch,calc.afterWarehouse,permit,salesperson,movementDate,note,id).run();
    for(const x of later) await db.prepare("UPDATE movements SET before_branch=?,after_branch=?,before_warehouse=?,after_warehouse=? WHERE id=?").bind(num(x.before_branch)+branchShift,num(x.after_branch)+branchShift,num(x.before_warehouse)+warehouseShift,num(x.after_warehouse)+warehouseShift,x.id).run();
    await audit("edit","movement",id,"تعديل حركة الصنف "+item.name+"؛ الكمية "+m.qty+" ← "+calc.qty+"؛ "+reason+"؛ تم تحديث الأرصدة اللاحقة");
    return json({ok:true,branch_qty:Math.max(0,nextBranch),warehouse_qty:Math.max(0,nextWarehouse)});
  }

  if (request.method === "POST" && path === "/api/admin/delete-movement") {
    if (!["admin","stock_manager","warehouse"].includes(user.role)) return json({error:"الحذف متاح لموظفي المخزون والإدارة فقط"},403);
    const b=await request.json().catch(()=>({})), id=Number(b.id||0), reason=clean(b.reason,300);
    if(!id||!reason)return json({error:"حدد الحركة وسبب الحذف"},400);
    const m=await db.prepare("SELECT * FROM movements WHERE id=?").bind(id).first();
    if(!m)return json({error:"الحركة غير موجودة"},404);
    const linked=await db.prepare("SELECT id FROM warehouse_events WHERE item_id=? AND permission_no=? LIMIT 1").bind(m.item_id,m.permission_no||"").first();
    if(linked)return json({error:"هذه الحركة مرتبطة بإذن مخزن. احذف الإذن من سجل حركات المخزن حتى يتم تصحيح الرصيد والدفعة معًا."},409);
    const item=await db.prepare("SELECT * FROM items WHERE id=?").bind(m.item_id).first();
    if(!item)return json({error:"الصنف المرتبط بالحركة غير موجود"},404);

    // Rebuild the movement chain from the balance immediately before this movement.
    // This avoids applying an old movement's delta directly to today's balance.
    const later=(await db.prepare("SELECT * FROM movements WHERE item_id=? AND id>? ORDER BY id ASC").bind(m.item_id,id).all()).results||[];
    const eventRows=(await db.prepare("SELECT permission_no FROM warehouse_events WHERE item_id=?").bind(m.item_id).all()).results||[];
    const linkedPermits=new Set(eventRows.map(x=>String(x.permission_no||"")));
    if(later.some(x=>linkedPermits.has(String(x.permission_no||""))))
      return json({error:"توجد حركات أحدث مرتبطة بدفعات أو أذون مخزن. احذف أو صحّح الإذن المرتبط أولًا حتى لا يختلف رصيد الدفعات عن رصيد المخزن."},409);

    let replay={branch_qty:num(m.before_branch),warehouse_qty:num(m.before_warehouse)};
    const rebuilt=[];
    for(const x of later){
      const calc=applyStockMovement(replay,x.type,x.qty);
      if(calc.error)
        return json({error:"لا يمكن حذف هذه الحركة بأمان لأن الحركة الأحدث رقم "+x.id+" ستصبح غير قابلة للتنفيذ بعد الحذف: "+calc.error+". راجع الحركات الأحدث أو احذف الحركة التابعة أولًا."},409);
      rebuilt.push({id:x.id,...calc});
      replay={branch_qty:calc.afterBranch,warehouse_qty:calc.afterWarehouse};
    }
    const statements=[
      db.prepare("DELETE FROM movements WHERE id=?").bind(id),
      ...rebuilt.map(x=>db.prepare("UPDATE movements SET before_branch=?,after_branch=?,before_warehouse=?,after_warehouse=? WHERE id=?")
        .bind(x.beforeBranch,x.afterBranch,x.beforeWarehouse,x.afterWarehouse,x.id)),
      db.prepare("UPDATE items SET branch_qty=?,warehouse_qty=?,updated_at=CURRENT_TIMESTAMP WHERE id=?")
        .bind(replay.branch_qty,replay.warehouse_qty,item.id)
    ];
    await db.batch(statements);
    await audit("delete","movement",id,"حذف حركة "+m.type+" للصنف #"+m.item_id+" — "+reason+"؛ أعيد احتساب الحركات الأحدث ورصيد الصنف");
    return json({ok:true,branch_qty:replay.branch_qty,warehouse_qty:replay.warehouse_qty,updated_movements:rebuilt.length});
  }

  if (request.method === "POST" && path === "/api/admin/delete-warehouse-event") {
    if (!["admin","stock_manager","warehouse"].includes(user.role)) return json({error:"الحذف متاح لموظفي المخزون والإدارة فقط"},403);
    const b=await request.json().catch(()=>({})), id=Number(b.id||0), reason=clean(b.reason,300);
    if(!id||!reason)return json({error:"حدد الإذن وسبب الحذف"},400);
    const ev=await db.prepare("SELECT * FROM warehouse_events WHERE id=?").bind(id).first();
    if(!ev)return json({error:"الإذن غير موجود"},404);
    const lot=ev.lot_id?await db.prepare("SELECT * FROM warehouse_lots WHERE id=?").bind(ev.lot_id).first():null;
    const item=await db.prepare("SELECT * FROM items WHERE id=?").bind(ev.item_id).first();
    if(!item)return json({error:"بيانات الصنف غير مكتملة"},409);
    if(ev.event_type==="inbound"){
      if(!lot)return json({error:"دفعة المخزن غير موجودة بالفعل؛ حدّث الصفحة لمزامنة السجل"},409);
      const activeLoan=await db.prepare("SELECT id FROM warehouse_cartela_loans WHERE lot_id=? AND status='out' LIMIT 1").bind(lot.id).first();
      if(activeLoan)return json({error:"لا يمكن حذف إذن دفعة كارتلة معارة حاليًا؛ أعدها أولًا"},409);
      // حذف الإذن يعني حذف الدفعة كلها، بما فيها أي قص/صرف تابع لها،
      // ثم إعادة بناء رصيد الصنف من الدفعات الباقية بدل طرح قيمة قديمة من رصيد غير متزامن.
      const lotEvents=await db.prepare("SELECT id,event_type,permission_no,salesperson FROM warehouse_events WHERE lot_id=?").bind(lot.id).all();
      const related=lotEvents.results||[];
      for(const child of related){
        if(child.event_type==="outbound"){
          await db.prepare("DELETE FROM movements WHERE id=(SELECT id FROM movements WHERE item_id=? AND permission_no=? AND type='sale_warehouse' ORDER BY id DESC LIMIT 1)").bind(item.id,child.permission_no||"").run();
        }else if(child.event_type==="cut"){
          await db.prepare("DELETE FROM movements WHERE id=(SELECT id FROM movements WHERE item_id=? AND permission_no=? AND type='sale_warehouse' AND note LIKE 'قص توب%' ORDER BY id DESC LIMIT 1)").bind(item.id,child.permission_no||"").run();
        }
      }
      await db.prepare("DELETE FROM warehouse_events WHERE lot_id=?").bind(lot.id).run();
      await db.prepare("DELETE FROM warehouse_lots WHERE id=?").bind(lot.id).run();
      await db.prepare("DELETE FROM movements WHERE id=(SELECT id FROM movements WHERE item_id=? AND permission_no=? AND type='in_warehouse' ORDER BY id DESC LIMIT 1)").bind(item.id,ev.permission_no||"").run();
      const totals=await db.prepare("SELECT COALESCE(SUM(CASE WHEN stock_type IN ('fabric_roll','cut_return') THEN length_cm/100.0 ELSE quantity END),0) AS total FROM warehouse_lots WHERE item_id=?").bind(item.id).first();
      const next=Number(num(totals?.total).toFixed(2));
      await db.prepare("UPDATE items SET warehouse_qty=?,updated_at=CURRENT_TIMESTAMP WHERE id=?").bind(next,item.id).run();
    } else if(ev.event_type==="outbound"){
      if(!lot)return json({error:"دفعة المخزن غير موجودة"},409);
      const next=num(item.warehouse_qty)+num(ev.quantity);
      await db.prepare("UPDATE warehouse_lots SET quantity=quantity+?,updated_at=CURRENT_TIMESTAMP WHERE id=?").bind(num(ev.quantity),lot.id).run();
      await db.prepare("UPDATE items SET warehouse_qty=?,updated_at=CURRENT_TIMESTAMP WHERE id=?").bind(next,item.id).run();
      await db.prepare("DELETE FROM warehouse_events WHERE id=?").bind(id).run();
      await db.prepare("DELETE FROM movements WHERE id=(SELECT id FROM movements WHERE item_id=? AND permission_no=? AND type='sale_warehouse' ORDER BY id DESC LIMIT 1)").bind(item.id,ev.permission_no||"").run();
    } else if(ev.event_type==="cut"){
      if(!lot)return json({error:"دفعة المخزن غير موجودة"},409);
      const restoreCm=num(ev.length_cm),after=Number((num(item.warehouse_qty)+restoreCm/100).toFixed(2));
      await db.prepare("UPDATE warehouse_lots SET length_cm=length_cm+?,updated_at=CURRENT_TIMESTAMP WHERE id=?").bind(restoreCm,lot.id).run();
      await db.prepare("UPDATE items SET warehouse_qty=?,updated_at=CURRENT_TIMESTAMP WHERE id=?").bind(after,item.id).run();
      await db.prepare("DELETE FROM warehouse_events WHERE id=?").bind(id).run();
      await db.prepare("DELETE FROM movements WHERE id=(SELECT id FROM movements WHERE item_id=? AND permission_no=? AND type='sale_warehouse' AND note LIKE 'قص توب%' ORDER BY id DESC LIMIT 1)").bind(item.id,ev.permission_no||"").run();
    } else if(ev.event_type==="return_transfer"){
      if(!lot)return json({error:"دفعة المرتجع غير موجودة"},409);
      const next=num(item.warehouse_qty)-num(ev.quantity);
      if(next < -0.0001)return json({error:"لا يمكن عكس تحويل المرتجع لأن الكمية لم تعد متاحة بالكامل"},409);
      await db.prepare("UPDATE items SET warehouse_qty=?,updated_at=CURRENT_TIMESTAMP WHERE id=?").bind(Math.max(0,next),item.id).run();
      await db.prepare("DELETE FROM warehouse_events WHERE id=?").bind(id).run();
      await db.prepare("DELETE FROM warehouse_lots WHERE id=?").bind(lot.id).run();
      await db.prepare("DELETE FROM movements WHERE item_id=? AND note=?").bind(item.id,"تحويل مرتجع #"+clean((ev.note||"").match(/#(\d+)/)?.[1]||"",30)).run();
      const retId=Number(((ev.note||"").match(/#(\d+)/)||[])[1]||0);
      if(retId) await db.prepare("UPDATE returns SET transferred_at='',transferred_by_name='' WHERE id=?").bind(retId).run();
    } else return json({error:"نوع الحركة غير مدعوم للحذف"},400);
    await audit("delete","warehouse_permission",id,"حذف إذن "+ev.permission_no+" ("+ev.event_type+") للصنف "+item.name+" — "+reason+"؛ تمت مزامنة رصيد الدفعات");
    return json({ok:true});
  }

  if (request.method === "GET" && path === "/api/showroom") {
    const rows = (await db.prepare("SELECT id,code,title,category,stand_location,colors_count,status,notes,updated_at FROM cartelas ORDER BY updated_at DESC, id DESC").all()).results || [];
    return json({ cartelas: rows });
  }

  if (request.method === "POST" && path === "/api/showroom/save") {
    if (!isFullManager && user.role !== "showroom") return json({ error: "مسؤولو الـShowroom أو الإدارة فقط يمكنهم إدارة الكارتلات" }, 403);
    const b = await request.json().catch(() => ({}));
    const id = Number(b.id || 0), code = clean(b.code, 60).toUpperCase(), title = clean(b.title, 160);
    const status = clean(b.status || "active", 30);
    if (!code || !title || !["active","updating","needs_refill","with_client","archived"].includes(status)) return json({error:"بيانات الكارتلة غير مكتملة"},400);
    try {
      if (id) await db.prepare("UPDATE cartelas SET code=?,title=?,category=?,linked_sku='',stand_location=?,colors_count=?,status=?,notes=?,updated_at=CURRENT_TIMESTAMP WHERE id=?").bind(code,title,clean(b.category||"ستائر",60),clean(b.stand_location,80),Math.max(0,Math.floor(num(b.colors_count))),status,clean(b.notes,400),id).run();
      else await db.prepare("INSERT INTO cartelas(code,title,category,linked_sku,stand_location,colors_count,status,notes) VALUES(?,?,?,'',?,?,?,?)").bind(code,title,clean(b.category||"ستائر",60),clean(b.stand_location,80),Math.max(0,Math.floor(num(b.colors_count))),status,clean(b.notes,400)).run();
    } catch { return json({error:"كود الكارتلة مستخدم بالفعل"},409); }
    await audit(id ? "update" : "create", "cartela", id || code, title);
    return json({ok:true});
  }

  if (request.method === "GET" && path === "/api/showroom/loans") {
    const rows = (await db.prepare("SELECT l.*, c.code AS cartela_code, c.title AS cartela_title FROM cartela_loans l JOIN cartelas c ON c.id=l.cartela_id ORDER BY l.id DESC LIMIT 200").all()).results || [];
    return json({ loans: rows });
  }

  if (request.method === "POST" && path === "/api/showroom/loan") {
    const b = await request.json().catch(() => ({}));
    const cartelaId = Number(b.cartela_id || 0);
    const employeeName = clean(b.employee_name, 100);
    const dueAt = clean(b.due_at, 40);
    if (!cartelaId || !employeeName) return json({ error: "اختر الكارتلة واكتب اسم الموظف المستلم" }, 400);
    const cartela = await db.prepare("SELECT id, code, title, status FROM cartelas WHERE id=?").bind(cartelaId).first();
    if (!cartela) return json({ error: "الكارتلة غير موجودة" }, 404);
    if (cartela.status === "with_client") return json({ error: "الكارتلة مسجلة بالفعل خارج المعرض" }, 409);
    const res = await db.prepare("INSERT INTO cartela_loans(cartela_id, employee_name, due_at, notes) VALUES(?,?,?,?)")
      .bind(cartelaId, employeeName, dueAt, clean(b.notes, 300)).run();
    await db.prepare("UPDATE cartelas SET status='with_client', updated_at=CURRENT_TIMESTAMP WHERE id=?").bind(cartelaId).run();
    const loanId = Number(res.meta?.last_row_id || 0);
    await audit("checkout", "cartela", cartelaId, "استلام بواسطة " + employeeName + (dueAt ? " — موعد الإرجاع: " + dueAt : ""));
    return json({ ok: true, id: loanId });
  }

  if (request.method === "POST" && path === "/api/showroom/return") {
    const b = await request.json().catch(() => ({}));
    const loanId = Number(b.loan_id || 0);
    const loan = await db.prepare("SELECT * FROM cartela_loans WHERE id=? AND status='borrowed'").bind(loanId).first();
    if (!loan) return json({ error: "عملية الاستعارة غير موجودة أو تم إرجاعها بالفعل" }, 404);
    await db.prepare("UPDATE cartela_loans SET status='returned', returned_at=CURRENT_TIMESTAMP, notes=CASE WHEN ?='' THEN notes ELSE ? END WHERE id=?")
      .bind(clean(b.notes, 300), clean(b.notes, 300), loanId).run();
    await db.prepare("UPDATE cartelas SET status='active', updated_at=CURRENT_TIMESTAMP WHERE id=?").bind(loan.cartela_id).run();
    await audit("checkin", "cartela", loan.cartela_id, "إرجاع من " + loan.employee_name);
    return json({ ok: true });
  }

  if (request.method === "GET" && path === "/api/returns") {
    const rows = (await db.prepare("SELECT r.*, i.sku, i.name AS item_name, i.unit FROM returns r JOIN items i ON i.id=r.item_id ORDER BY r.id DESC LIMIT 200").all()).results || [];
    return json({returns:rows});
  }

  if (request.method === "POST" && path === "/api/returns/create") {
    const b = await request.json().catch(() => ({}));
    let itemId = Number(b.item_id || 0), qty = num(b.qty, NaN), reason = clean(b.reason,200);
    const condition = clean(b.condition,20), salesperson=clean(b.salesperson,100), permit=clean(b.permission_no,80), movementDate=clean(b.movement_date,10);
    if(!Number.isFinite(qty)||qty<=0||!reason||!VALID_SALESPEOPLE.has(salesperson)||!permit||!/^\d{4}-\\d{2}-\\d{2}$/.test(movementDate)||!["good","inspect","damaged"].includes(condition)) return json({error:"أكمل الكمية والسبب ورقم الإذن والتاريخ واختر السيلز وحالة البضاعة"},400);
    let item = itemId ? await db.prepare("SELECT id,color FROM items WHERE id=?").bind(itemId).first() : null;
    if (!item && clean(b.item_name,160)) {
      const itemName=clean(b.item_name,160), color=clean(b.color,60);
      item=await db.prepare("SELECT id,color FROM items WHERE name=? AND color=? LIMIT 1").bind(itemName,color).first();
      if(!item && !color) item=await db.prepare("SELECT id,color FROM items WHERE name=? LIMIT 1").bind(itemName).first();
      if(!item){
        const catRow=await db.prepare("SELECT category FROM fabric_catalog WHERE name=? ORDER BY CASE category WHEN 'تنجيد' THEN 1 WHEN 'ستاير' THEN 2 ELSE 3 END LIMIT 1").bind(itemName).first();
        const catalogCat=catRow?.category || "ستاير", cat=catalogCat==="تنجيد"?"قماش تنجيد":catalogCat==="كارتلات"?"كارتلات":"ستائر";
        const sku="RET-"+Date.now().toString(36).toUpperCase();
        const created=await db.prepare("INSERT INTO items(sku,name,category,color,unit,branch_qty,warehouse_qty) VALUES(?,?,?,?,?,0,0)").bind(sku,itemName,cat,color,cat==="كارتلات"?"قطعة":"متر").run();
        await db.prepare("INSERT OR IGNORE INTO fabric_catalog(name,category,created_by_id,created_by_name) VALUES(?,?,?,?)").bind(itemName,catalogCat,user.id,user.name).run();
        item={id:Number(created.meta?.last_row_id||0),color}; itemId=item.id;
      } else itemId=item.id;
    }
    if (!item || !Number.isFinite(qty) || qty <= 0 || !reason || !VALID_SALESPEOPLE.has(salesperson) || !permit || !/^\d{4}-\d{2}-\d{2}$/.test(movementDate) || clean(b.color,60) !== clean(item?.color,60) || !["good","inspect","damaged"].includes(condition)) return json({error:"راجع اسم الصنف والكمية والسبب ورقم الإذن والتاريخ واختر السيلز"},400);
    const res = await db.prepare("INSERT INTO returns(item_id,qty,reason,condition,invoice_ref,created_by_id,created_by_name,color,length_cm,salesperson,permission_no,movement_date) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)").bind(itemId,qty,reason,condition,permit,user.id,user.name,clean(b.color,60),Math.floor(num(b.length_cm,0)),salesperson,permit,movementDate).run();
    const id = Number(res.meta?.last_row_id || 0);
    await audit("create","return",id,reason);
    return json({ok:true,id});
  }

  if (request.method === "POST" && path === "/api/returns/review") {
    if (!isFullManager) return json({error:"اعتماد المرتجعات للإدارة فقط"},403);
    const b = await request.json().catch(() => ({}));
    const id = Number(b.id || 0), decision = clean(b.decision,30), note = clean(b.note,300);
    const ret = await db.prepare("SELECT * FROM returns WHERE id=? AND status='pending'").bind(id).first();
    if (!ret) return json({error:"المرتجع غير موجود أو تمت مراجعته"},404);
    if (!["approved_restock","approved_damaged","rejected"].includes(decision)) return json({error:"قرار الاعتماد غير صحيح"},400);
    // اعتماد المرتجع إداري فقط؛ إضافته للمخزن تتم لاحقًا من مسؤول المخزون عبر مسار التحويل.
    await db.prepare("UPDATE returns SET status=?,reviewed_by_name=?,reviewed_at=CURRENT_TIMESTAMP WHERE id=?").bind(decision,user.name,id).run();
    await audit("review", "return", id, decision + (note ? " — " + note : ""));
    return json({ok:true});
  }


  if (request.method === "GET" && path === "/api/salespeople") {
    const rows=(await db.prepare("SELECT name FROM salespeople WHERE active=1 ORDER BY id").all()).results||[];
    return json({salespeople:rows.map(x=>x.name)});
  }
  if (request.method === "GET" && path === "/api/warehouse/lots") {
    const lots=(await db.prepare("SELECT l.*,i.name AS item_name,i.sku,i.color FROM warehouse_lots l JOIN items i ON i.id=l.item_id ORDER BY l.id DESC LIMIT 500").all()).results||[];
    const events=(await db.prepare("SELECT e.*,i.name AS item_name,i.sku FROM warehouse_events e JOIN items i ON i.id=e.item_id ORDER BY e.id DESC LIMIT 500").all()).results||[];
    const cartelaLoans=(await db.prepare("SELECT l.*,i.name AS item_name,i.sku,i.color FROM warehouse_cartela_loans l JOIN items i ON i.id=l.item_id WHERE l.status='out' ORDER BY l.id DESC LIMIT 500").all()).results||[];
    return json({lots,events,cartelaLoans});
  }

  if (request.method === "POST" && path === "/api/warehouse/lots/edit") {
    if(!["admin","stock_manager","warehouse"].includes(user.role))return json({error:"التعديل متاح لموظفي المخزون والإدارة فقط"},403);
    const b=await request.json().catch(()=>({})),id=Number(b.id||0),qty=num(b.quantity,NaN),cm=Math.floor(num(b.length_cm,0)),permit=clean(b.permission_no,80),sales=clean(b.salesperson,100),date=clean(b.movement_date,10),reason=clean(b.reason,300);
    const lot=await db.prepare("SELECT * FROM warehouse_lots WHERE id=?").bind(id).first();if(!lot)return json({error:"الدفعة غير موجودة"},404);
    const roll=["fabric_roll","cut_return"].includes(lot.stock_type),oldAmount=roll?Number(lot.length_cm||0):Number(lot.quantity||0),newAmount=roll?cm:qty;
    if(!Number.isFinite(newAmount)||newAmount<0||!permit||!/^\\d{4}-\\d{2}-\\d{2}$/.test(date)||!reason)return json({error:"راجع الكمية ورقم الإذن والتاريخ وسبب التعديل"},400);
    if(!roll&&(!Number.isFinite(qty)||!VALID_SALESPEOPLE.has(sales)))return json({error:"الكمية أو اسم السيلز غير صحيح"},400);
    const ev=await db.prepare("SELECT * FROM warehouse_events WHERE lot_id=? ORDER BY id").bind(id).all(),events=ev.results||[];
    if(events.length!==1||events[0].event_type!=="inbound")return json({error:"لا يمكن تعديل دفعة تم القص أو الصرف أو إرجاع جزء منها. استخدم تسوية الرصيد أو صحح الحركات التابعة أولًا."},409);
    const item=await db.prepare("SELECT * FROM items WHERE id=?").bind(lot.item_id).first();if(!item)return json({error:"الصنف غير موجود"},404);
    const delta=roll?(newAmount-oldAmount)/100:newAmount-oldAmount,next=Number((num(item.warehouse_qty)+delta).toFixed(2));
    if(next< -0.0001)return json({error:"التعديل سيجعل رصيد المخزن بالسالب"},409);
    await db.prepare("UPDATE items SET warehouse_qty=?,updated_at=CURRENT_TIMESTAMP WHERE id=?").bind(Math.max(0,next),item.id).run();
    await db.prepare("UPDATE warehouse_lots SET quantity=?,length_cm=?,permission_no=?,salesperson=?,movement_date=?,updated_at=CURRENT_TIMESTAMP WHERE id=?").bind(roll?0:newAmount,roll?newAmount:0,permit,sales,date,id).run();
    await db.prepare("UPDATE warehouse_events SET quantity=?,length_cm=?,permission_no=?,salesperson=?,movement_date=?,note=? WHERE id=?").bind(roll?0:newAmount,roll?newAmount:0,permit,sales,date,"تم تعديل الدفعة: "+reason,events[0].id).run();
    await audit("edit","warehouse_lot",id,"تعديل دفعة "+item.name+"؛ "+oldAmount+" ← "+newAmount+"؛ "+reason);
    return json({ok:true,warehouse_qty:Math.max(0,next)});
  }
  if (request.method === "POST" && path === "/api/warehouse/lots/delete") {
    if(!["admin","stock_manager","warehouse"].includes(user.role))return json({error:"الحذف متاح لموظفي المخزون والإدارة فقط"},403);
    const b=await request.json().catch(()=>({})),id=Number(b.id||0),reason=clean(b.reason,300);
    if(!id||!reason)return json({error:"حدد الدفعة وسبب الحذف"},400);
    const lot=await db.prepare("SELECT * FROM warehouse_lots WHERE id=?").bind(id).first();if(!lot)return json({error:"الدفعة غير موجودة"},404);
    const loan=await db.prepare("SELECT id FROM warehouse_cartela_loans WHERE lot_id=? AND status='out' LIMIT 1").bind(id).first();
    if(loan)return json({error:"لا يمكن حذف دفعة كارتلة معارة حاليًا؛ أعدها أولًا"},409);
    const item=await db.prepare("SELECT * FROM items WHERE id=?").bind(lot.item_id).first();if(!item)return json({error:"الصنف غير موجود"},404);
    const before=num(item.warehouse_qty);
    await db.prepare("DELETE FROM warehouse_events WHERE lot_id=?").bind(id).run();
    await db.prepare("DELETE FROM warehouse_lots WHERE id=?").bind(id).run();
    const remaining=await db.prepare("SELECT COALESCE(SUM(CASE WHEN stock_type IN ('fabric_roll','cut_return') THEN length_cm/100.0 ELSE quantity END),0) AS total FROM warehouse_lots WHERE item_id=?").bind(item.id).first();
    const next=Number(num(remaining?.total).toFixed(2));
    await db.prepare("UPDATE items SET warehouse_qty=?,updated_at=CURRENT_TIMESTAMP WHERE id=?").bind(next,item.id).run();
    await db.prepare("DELETE FROM movements WHERE item_id=? AND permission_no=? AND type IN ('in_warehouse','sale_warehouse')").bind(item.id,lot.permission_no).run();
    await audit("delete","warehouse_lot",id,"حذف دفعة "+item.name+" وإعادة احتساب الرصيد من الدفعات المتبقية؛ "+before+" ← "+next+"؛ "+reason);
    return json({ok:true,warehouse_qty:next,reconciled:true});
  }

  if (request.method === "POST" && path === "/api/warehouse/inbound") {
    if(!["admin","warehouse","stock_manager"].includes(user.role)) return json({error:"غير مصرح"},403);
    const b=await request.json().catch(()=>({})); let itemId=Number(b.item_id||0); const type=clean(b.stock_type,40), permit=clean(b.permission_no,80), sales=clean(b.salesperson,100), movementDate=clean(b.movement_date,10), qty=num(b.quantity,NaN), cm=Math.floor(num(b.length_cm,0));
    if((!itemId&&!clean(b.item_name,160))||!["commercial_cartela","consumer_cartela","fabric_roll","cut_return"].includes(type)||!permit||!VALID_SALESPEOPLE.has(sales)||!/^\d{4}-\d{2}-\d{2}$/.test(movementDate)||(["fabric_roll","cut_return"].includes(type)?cm<=0:(!Number.isFinite(qty)||qty<=0))) return json({error:"أكمل الصنف والنوع ورقم الإذن والسيلز والكمية أو الطول"},400);
    let item=itemId?await db.prepare("SELECT * FROM items WHERE id=?").bind(itemId).first():null;
    if(!item && clean(b.item_name,160)){
      const itemName=clean(b.item_name,160);
      item=await db.prepare("SELECT * FROM items WHERE name=? LIMIT 1").bind(itemName).first();
      if(!item){
        const catRow=await db.prepare("SELECT category FROM fabric_catalog WHERE name=? ORDER BY CASE category WHEN 'تنجيد' THEN 1 WHEN 'ستاير' THEN 2 ELSE 3 END LIMIT 1").bind(itemName).first();
        const catalogCategory=catRow?.category || (type.includes("cartela")?"كارتلات":"ستاير");
        const category=catalogCategory==="تنجيد"?"قماش تنجيد":catalogCategory==="كارتلات"?"كارتلات":"ستائر", sku="WH-"+Date.now().toString(36).toUpperCase();
        const made=await db.prepare("INSERT INTO items(sku,name,category,stock_category,unit,branch_qty,warehouse_qty) VALUES(?,?,?,?,?,0,0)").bind(sku,itemName,category,type.includes("cartela")?"cartelas":type==="cut_return"?"cut_fabric":"full_rolls",category==="كارتلات"?"قطعة":"متر").run();
        itemId=Number(made.meta?.last_row_id||0); item=await db.prepare("SELECT * FROM items WHERE id=?").bind(itemId).first();
        await db.prepare("INSERT OR IGNORE INTO fabric_catalog(name,category,created_by_id,created_by_name) VALUES(?,?,?,?)").bind(itemName,catalogCategory,user.id,user.name).run();
      } else itemId=item.id;
    }
    if(!item)return json({error:"اختار الصنف من الكتالوج أو أضفه أولًا"},400);
    const r=await db.prepare("INSERT INTO warehouse_lots(item_id,stock_type,permission_no,salesperson,quantity,length_cm,created_by_id,created_by_name,movement_date) VALUES(?,?,?,?,?,?,?,?,?)").bind(itemId,type,permit,sales,["fabric_roll","cut_return"].includes(type)?0:qty,["fabric_roll","cut_return"].includes(type)?cm:0,user.id,user.name,movementDate).run(), lot=Number(r.meta?.last_row_id||0);
    await db.prepare("INSERT INTO warehouse_events(lot_id,item_id,event_type,quantity,length_cm,permission_no,salesperson,actor_id,actor_name,note,movement_date) VALUES(?,?,'inbound',?,?,?,?,?,?,?,?)").bind(lot,itemId,["fabric_roll","cut_return"].includes(type)?0:qty,cm,permit,sales,user.id,user.name,"إذن دخول",movementDate).run();
    {const added=["fabric_roll","cut_return"].includes(type)?cm/100:qty,before=num(item.warehouse_qty),after=num(before+added);await db.prepare("UPDATE items SET warehouse_qty=?,updated_at=CURRENT_TIMESTAMP WHERE id=?").bind(after,itemId).run();await db.prepare("INSERT INTO movements(item_id,type,qty,before_branch,after_branch,before_warehouse,after_warehouse,note,actor_email,actor_name,permission_no,salesperson,movement_date) VALUES(?,'in_warehouse',?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)").bind(itemId,added,item.branch_qty,item.branch_qty,before,after,"إذن "+permit+" — "+sales,user.email,user.name,permit,sales,movementDate).run();}
    return json({ok:true,id:lot});
  }

  if (request.method === "POST" && path === "/api/warehouse/outbound") {
    if(!["admin","warehouse","stock_manager"].includes(user.role))return json({error:"صرف الكارتلات من صلاحية مسؤول المخزون فقط"},403);
    const b=await request.json().catch(()=>({})),id=Number(b.lot_id||0),qty=Math.floor(num(b.quantity,0)),sales=clean(b.salesperson,100),permit=clean(b.permission_no,80),date=clean(b.movement_date,10);
    const lot=await db.prepare("SELECT * FROM warehouse_lots WHERE id=?").bind(id).first();
    if(!lot||!["commercial_cartela","consumer_cartela"].includes(lot.stock_type)||qty<1||qty>num(lot.quantity)||!VALID_SALESPEOPLE.has(sales)||!/^[0-9]{4}-[0-9]{2}-[0-9]{2}$/.test(date))return json({error:"حدد كارتلة وكمية صحيحة والسيلز والتاريخ"},400);
    const item=await db.prepare("SELECT * FROM items WHERE id=?").bind(lot.item_id).first();if(!item||num(item.warehouse_qty)<qty)return json({error:"رصيد المخزن غير كافٍ"},409);
    await db.prepare("UPDATE warehouse_lots SET quantity=quantity-?,updated_at=CURRENT_TIMESTAMP WHERE id=?").bind(qty,id).run();
    await db.prepare("UPDATE items SET warehouse_qty=warehouse_qty-?,updated_at=CURRENT_TIMESTAMP WHERE id=?").bind(qty,item.id).run();
    await db.prepare("INSERT INTO warehouse_cartela_loans(lot_id,item_id,quantity,salesperson,permission_no,issued_by_id,issued_by_name,issued_date) VALUES(?,?,?,?,?,?,?,?)").bind(id,item.id,qty,sales,permit,user.id,user.name,date).run();
    await db.prepare("INSERT INTO warehouse_events(lot_id,item_id,event_type,quantity,permission_no,salesperson,actor_id,actor_name,note,movement_date) VALUES(?,?,'outbound',?,?,?,?,?,?,?)").bind(id,item.id,qty,permit,sales,user.id,user.name,"كارتلة خرجت مع السيلز",date).run();
    await db.prepare("INSERT INTO movements(item_id,type,qty,before_branch,after_branch,before_warehouse,after_warehouse,note,actor_email,actor_name,permission_no,salesperson,movement_date) VALUES(?,'sale_warehouse',?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)").bind(item.id,qty,item.branch_qty,item.branch_qty,item.warehouse_qty,item.warehouse_qty-qty,"كارتلة خرجت مع "+sales,user.email,user.name,permit,sales,date).run();
    return json({ok:true});
  }
  if (request.method === "POST" && path === "/api/warehouse/cartela-return") {
    if(!["admin","warehouse","stock_manager"].includes(user.role))return json({error:"إرجاع الكارتلات للمخزون من صلاحية مسؤول المخزون فقط"},403);
    const b=await request.json().catch(()=>({})),id=Number(b.id||0),date=clean(b.returned_date,10);
    const loan=await db.prepare("SELECT * FROM warehouse_cartela_loans WHERE id=? AND status='out'").bind(id).first();
    if(!loan)return json({error:"الكارتلة غير موجودة ضمن الكارتلات الخارجة أو تم إرجاعها بالفعل"},404);
    if(!/^[0-9]{4}-[0-9]{2}-[0-9]{2}$/.test(date))return json({error:"تاريخ الرجوع غير صحيح"},400);
    const item=await db.prepare("SELECT * FROM items WHERE id=?").bind(loan.item_id).first();
    const lot=await db.prepare("SELECT * FROM warehouse_lots WHERE id=?").bind(loan.lot_id).first();
    if(!item||!lot)return json({error:"بيانات الكارتلة غير مكتملة"},409);
    const marked=await db.prepare("UPDATE warehouse_cartela_loans SET status='returned',returned_by_id=?,returned_by_name=?,returned_date=? WHERE id=? AND status='out'").bind(user.id,user.name,date,id).run();
    if(Number(marked.meta?.changes||0)!==1)return json({error:"تم تسجيل رجوع الكارتلة بالفعل"},409);
    await db.prepare("UPDATE warehouse_lots SET quantity=quantity+?,updated_at=CURRENT_TIMESTAMP WHERE id=?").bind(loan.quantity,loan.lot_id).run();
    await db.prepare("UPDATE items SET warehouse_qty=warehouse_qty+?,updated_at=CURRENT_TIMESTAMP WHERE id=?").bind(loan.quantity,loan.item_id).run();
    await db.prepare("INSERT INTO warehouse_events(lot_id,item_id,event_type,quantity,permission_no,salesperson,actor_id,actor_name,note,movement_date) VALUES(?,?,'return',?,?,?,?,?,?,?)").bind(loan.lot_id,loan.item_id,loan.quantity,loan.permission_no,loan.salesperson,user.id,user.name,"إرجاع كارتلة من السيلز "+loan.salesperson,date).run();
    await db.prepare("INSERT INTO movements(item_id,type,qty,before_branch,after_branch,before_warehouse,after_warehouse,note,actor_email,actor_name,permission_no,salesperson,movement_date) VALUES(?,'in_warehouse',?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)").bind(item.id,loan.quantity,item.branch_qty,item.branch_qty,item.warehouse_qty,item.warehouse_qty+loan.quantity,"رجوع كارتلة من "+loan.salesperson,user.email,user.name,loan.permission_no,loan.salesperson,date).run();
    return json({ok:true});
  }
  if (request.method === "POST" && path === "/api/warehouse/cut-item") {
    if(!["admin","warehouse","stock_manager"].includes(user.role))return json({error:"غير مصرح"},403);
    const b=await request.json().catch(()=>({})),itemId=Number(b.item_id||0),cm=Math.floor(num(b.length_cm,0)),permit=clean(b.permission_no,80),sales=clean(b.salesperson,100),movementDate=clean(b.movement_date,10);
    if(!itemId||cm<=0||!permit||!VALID_SALESPEOPLE.has(sales)||!/^\d{4}-\d{2}-\d{2}$/.test(movementDate))return json({error:"أكمل الصنف وطول القص والإذن والسيلز والتاريخ"},400);
    const item=await db.prepare("SELECT * FROM items WHERE id=?").bind(itemId).first();
    if(!item||Math.round(num(item.warehouse_qty)*100)<cm)return json({error:"الرصيد الإجمالي للصنف لا يكفي عملية القص"},409);
    const lots=(await db.prepare("SELECT * FROM warehouse_lots WHERE item_id=? AND stock_type IN ('fabric_roll','cut_return') AND length_cm>0 ORDER BY id").bind(itemId).all()).results||[];
    const total=lots.reduce((n,l)=>n+Number(l.length_cm||0),0);
    if(total<cm)return json({error:"رصيد التوبات المسجلة أقل من الرصيد الإجمالي. راجع أرصدة التوبات قبل القص."},409);
    let remaining=cm;
    for(const lot of lots){
      if(remaining<=0)break;
      const take=Math.min(remaining,Number(lot.length_cm||0));
      if(!take)continue;
      await db.prepare("UPDATE warehouse_lots SET length_cm=length_cm-?,updated_at=CURRENT_TIMESTAMP WHERE id=?").bind(take,lot.id).run();
      await db.prepare("INSERT INTO warehouse_events(lot_id,item_id,event_type,length_cm,permission_no,salesperson,actor_id,actor_name,note,movement_date) VALUES(?,?,'cut',?,?,?,?,?,?,?)").bind(lot.id,itemId,take,permit,sales,user.id,user.name,"قص من الرصيد الإجمالي للصنف",movementDate).run();
      remaining-=take;
    }
    const before=num(item.warehouse_qty),after=Number((before-cm/100).toFixed(2));
    await db.prepare("UPDATE items SET warehouse_qty=?,updated_at=CURRENT_TIMESTAMP WHERE id=?").bind(after,itemId).run();
    await db.prepare("INSERT INTO movements(item_id,type,qty,before_branch,after_branch,before_warehouse,after_warehouse,note,actor_email,actor_name,permission_no,salesperson,movement_date) VALUES(?,'sale_warehouse',?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)").bind(itemId,cm/100,item.branch_qty,item.branch_qty,before,after,"قص من إجمالي الرصيد — "+permit+" — "+sales,user.email,user.name,permit,sales,movementDate).run();
    return json({ok:true,remaining_cm:Math.round(after*100)});
  }
  if (request.method === "POST" && path === "/api/warehouse/cut") {
    if(!isFullManager && !["showroom","showroom_returns"].includes(user.role))return json({error:"غير مصرح"},403);
    const b=await request.json().catch(()=>({})),id=Number(b.lot_id||0),cm=Math.floor(num(b.length_cm,0)),permit=clean(b.permission_no,80),sales=clean(b.salesperson,100),movementDate=clean(b.movement_date,10);
    const lot=await db.prepare("SELECT * FROM warehouse_lots WHERE id=? AND stock_type IN ('fabric_roll','cut_return')").bind(id).first();
    if(!lot||cm<=0||cm>Number(lot.length_cm)||!permit||!VALID_SALESPEOPLE.has(sales)||!/^\d{4}-\d{2}-\d{2}$/.test(movementDate))return json({error:"طول القص أو بيانات الإذن غير صحيحة"},400);
    const item=await db.prepare("SELECT * FROM items WHERE id=?").bind(lot.item_id).first();if(!item||num(item.warehouse_qty)<cm/100)return json({error:"رصيد الصنف الإجمالي لا يسمح بعملية القص"},409);
    await db.prepare("UPDATE warehouse_lots SET length_cm=length_cm-?,updated_at=CURRENT_TIMESTAMP WHERE id=?").bind(cm,id).run();
    const before=num(item.warehouse_qty),after=num(before-cm/100);
    await db.prepare("UPDATE items SET warehouse_qty=?,updated_at=CURRENT_TIMESTAMP WHERE id=?").bind(after,item.id).run();
    await db.prepare("INSERT INTO warehouse_events(lot_id,item_id,event_type,length_cm,permission_no,salesperson,actor_id,actor_name,note,movement_date) VALUES(?,?,'cut',?,?,?,?,?,?,?)").bind(id,lot.item_id,cm,permit,sales,user.id,user.name,clean(b.note,300),movementDate).run();
    await db.prepare("INSERT INTO movements(item_id,type,qty,before_branch,after_branch,before_warehouse,after_warehouse,note,actor_email,actor_name,permission_no,salesperson,movement_date) VALUES(?,'sale_warehouse',?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)").bind(item.id,cm/100,item.branch_qty,item.branch_qty,before,after,"قص توب "+permit+" — "+sales,user.email,user.name,permit,sales,movementDate).run();
    const rem=Number(lot.length_cm)-cm;return json({ok:true,remaining_cm:rem,remaining_m:Math.floor(rem/100),remaining_remainder_cm:rem%100});
  }
  if (request.method === "POST" && path === "/api/returns/transfer") {
    if(!["admin","warehouse"].includes(user.role))return json({error:"النقل لمسؤولي المخزون فقط"},403);
    const b=await request.json().catch(()=>({})),id=Number(b.id||0),ret=await db.prepare("SELECT * FROM returns WHERE id=? AND status='approved_restock' AND transferred_at=''").bind(id).first();
    if(!ret)return json({error:"المرتجع غير معتمد أو تم تحويله بالفعل"},409);
    const item=await db.prepare("SELECT * FROM items WHERE id=?").bind(ret.item_id).first();if(!item)return json({error:"الصنف غير موجود"},404);
    const before=num(item.warehouse_qty),after=before+num(ret.qty);
    await db.prepare("UPDATE items SET warehouse_qty=?,updated_at=CURRENT_TIMESTAMP WHERE id=?").bind(after,item.id).run();
    await db.prepare("INSERT INTO movements(item_id,type,qty,before_branch,after_branch,before_warehouse,after_warehouse,note,actor_email,actor_name,permission_no,salesperson,movement_date) VALUES(?,'return_to_warehouse',?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)").bind(item.id,ret.qty,item.branch_qty,item.branch_qty,before,after,"تحويل مرتجع #"+id,user.email,user.name,ret.permission_no||("RETURN-"+id),ret.salesperson||"",ret.movement_date||"").run();
    const lotRes=await db.prepare("INSERT INTO warehouse_lots(item_id,stock_type,permission_no,salesperson,quantity,length_cm,created_by_id,created_by_name,movement_date) VALUES(?,'cut_return',?,?,?,0,?,?,?)").bind(item.id,ret.permission_no||("RETURN-"+id),ret.salesperson||"",num(ret.qty),user.id,user.name,ret.movement_date||"").run();
    const lotId=Number(lotRes.meta?.last_row_id||0);
    await db.prepare("INSERT INTO warehouse_events(lot_id,item_id,event_type,quantity,permission_no,salesperson,actor_id,actor_name,note,movement_date) VALUES(?,?,'return_transfer',?,?,?,?,?,?,?)").bind(lotId,item.id,num(ret.qty),ret.permission_no||("RETURN-"+id),ret.salesperson||"",user.id,user.name,"تحويل مرتجع #"+id,ret.movement_date||"").run();
    await db.prepare("UPDATE returns SET transferred_at=CURRENT_TIMESTAMP,transferred_by_name=? WHERE id=?").bind(user.name,id).run();return json({ok:true});
  }
  if (path === "/api/showroom/notifications" || path === "/api/showroom/push-subscription") {
    if (!["showroom","showroom_returns"].includes(user.role)) return json({error:"إشعارات الاستعارات مخصصة لمسؤولي الشو روم والأستاندات فقط"},403);
    if (request.method === "GET" && path === "/api/showroom/notifications") {
      const rows=(await db.prepare("SELECT * FROM showroom_notifications WHERE user_id=? AND resolved_at='' ORDER BY created_at DESC LIMIT 50").bind(user.id).all()).results||[];
      return json({notifications:rows});
    }
    if (request.method === "POST" && path === "/api/showroom/push-subscription") {
      const b=await request.json().catch(()=>({})),sub=b.subscription||{};
      const endpoint=clean(sub.endpoint,2000),p256dh=clean(sub.keys?.p256dh,200),auth=clean(sub.keys?.auth,200);
      if(!endpoint.startsWith("https://")||!p256dh||!auth)return json({error:"بيانات اشتراك الإشعارات غير مكتملة"},400);
      await db.prepare("INSERT INTO showroom_push_subscriptions(user_id,endpoint,p256dh,auth) VALUES(?,?,?,?) ON CONFLICT(endpoint) DO UPDATE SET user_id=excluded.user_id,p256dh=excluded.p256dh,auth=excluded.auth").bind(user.id,endpoint,p256dh,auth).run();
      return json({ok:true});
    }
    return json({error:"طريقة الطلب غير مدعومة"},405);
  }

  if (request.method === "GET" && path === "/api/showroom/stands") {
    const items=(await db.prepare("SELECT * FROM showroom_stand_inventory ORDER BY stand_no,position_no,id").all()).results||[];
    const standTypes=(await db.prepare("SELECT stand_no,stand_type FROM showroom_stand_types ORDER BY stand_no").all()).results||[];
    return json({items,standTypes});
  }
  if (request.method === "POST" && path === "/api/showroom/stands/types") {
    if(!isFullManager)return json({error:"تعديل تقسيم الأستاندات متاح لمدير الاستوك أو الأدمن فقط"},403);
    const b=await request.json().catch(()=>({})),types=Array.isArray(b.types)?b.types:[];
    if(types.length!==12||types.some(x=>!Number.isInteger(Number(x.stand_no))||Number(x.stand_no)<1||Number(x.stand_no)>12||!["ستاير خفيف","ستاير تقيل","حرير","تنجيد","كوشن","استاند مجمع"].includes(String(x.stand_type))))return json({error:"راجع نوع كل استاند من 1 إلى 12"},400);
    for(const x of types)await db.prepare("INSERT INTO showroom_stand_types(stand_no,stand_type,updated_by_name,updated_at) VALUES(?,?,?,CURRENT_TIMESTAMP) ON CONFLICT(stand_no) DO UPDATE SET stand_type=excluded.stand_type,updated_by_name=excluded.updated_by_name,updated_at=CURRENT_TIMESTAMP").bind(Number(x.stand_no),String(x.stand_type),user.name).run();
    await audit("update","showroom_stand_types",0,"تعديل أنواع الأستاندات الـ12");
    return json({ok:true});
  }
  if (request.method === "POST" && path === "/api/showroom/stands/save") {
    if(!isFullManager && !["showroom","showroom_returns"].includes(user.role))return json({error:"غير مصرح"},403);
    const b=await request.json().catch(()=>({})),name=clean(b.item_name,160),type=clean(b.cartela_type,20),head=clean(b.head_color,20),stand=Number(b.stand_no),qty=Math.floor(num(b.quantity,1));
    if(!name||!["cardboard","leather"].includes(type)||!["cream","brown","black"].includes(head)||!Number.isInteger(stand)||stand<1||stand>12||qty<1)return json({error:"راجع اسم الكارتلة والنوع والهيد والستاند والكمية"},400);
    const pos=await db.prepare("SELECT COALESCE(MAX(position_no),0)+1 AS next FROM showroom_stand_inventory WHERE stand_no=?").bind(stand).first();
    await db.prepare("INSERT OR IGNORE INTO fabric_catalog(name,category,created_by_id,created_by_name) VALUES(?,'كارتلات',?,?)").bind(name,user.id,user.name).run();
    await db.prepare("INSERT INTO showroom_stand_inventory(item_name,cartela_type,head_color,stand_no,quantity,updated_by_id,updated_by_name,permission_no,salesperson,movement_date,position_no,status) VALUES(?,?,?,?,?,?,?,'','','',?,'in_stand')").bind(name,type,head,stand,qty,user.id,user.name,Number(pos?.next||1)).run();
    await audit("add","showroom_stand",stand,name+" × "+qty+" — ستاند "+stand+" — ترتيب "+Number(pos?.next||1));
    return json({ok:true,position_no:Number(pos?.next||1)});
  }
  if (request.method === "POST" && path === "/api/showroom/stands/adjust") {
    if(!isFullManager && !["showroom","showroom_returns"].includes(user.role))return json({error:"غير مصرح"},403);
    const b=await request.json().catch(()=>({})),id=Number(b.id||0),quantity=Number(b.quantity),reason=clean(b.reason,200);
    const row=await db.prepare("SELECT * FROM showroom_stand_inventory WHERE id=? AND status='in_stand'").bind(id).first();
    if(!row||!Number.isInteger(quantity)||quantity<0||quantity>100000)return json({error:"حدد كارتلة موجودة بالستاند وعددًا صحيحًا غير سالب"},400);
    if(quantity===0) await db.prepare("DELETE FROM showroom_stand_inventory WHERE id=? AND status='in_stand'").bind(id).run();
    else await db.prepare("UPDATE showroom_stand_inventory SET quantity=?,updated_by_id=?,updated_by_name=?,updated_at=CURRENT_TIMESTAMP WHERE id=? AND status='in_stand'").bind(quantity,user.id,user.name,id).run();
    await audit("adjust","showroom_stand",id,row.item_name+" — تعديل العدد من "+row.quantity+" إلى "+quantity+(reason?" — "+reason:""));
    return json({ok:true,quantity});
  }
  if (request.method === "POST" && path === "/api/showroom/stands/remove") {
    if(!isFullManager && !["showroom","showroom_returns"].includes(user.role))return json({error:"غير مصرح"},403);
    const b=await request.json().catch(()=>({})),id=Number(b.id||0),qty=Math.floor(num(b.quantity,0)),sales=clean(b.salesperson,100),dueAt=clean(b.due_at,40),row=await db.prepare("SELECT * FROM showroom_stand_inventory WHERE id=?").bind(id).first();
    if(!row||row.status==="outside"||qty<=0||qty>Number(row.quantity)||!VALID_SALESPEOPLE.has(sales)||!dueAt||!Number.isFinite(Date.parse(dueAt))||Date.parse(dueAt)<=Date.now())return json({error:"حدد كارتلة موجودة وكمية واسم السيلز وموعد إرجاع مستقبلي صحيح"},400);
    if(qty===Number(row.quantity)){
      await db.prepare("UPDATE showroom_stand_inventory SET status='outside',borrowed_to=?,out_at=CURRENT_TIMESTAMP,due_at=?,overdue_notified_at='',updated_by_id=?,updated_by_name=?,updated_at=CURRENT_TIMESTAMP WHERE id=?").bind(sales,dueAt,user.id,user.name,id).run();
    } else {
      await db.prepare("UPDATE showroom_stand_inventory SET quantity=quantity-?,updated_by_id=?,updated_by_name=?,updated_at=CURRENT_TIMESTAMP WHERE id=?").bind(qty,user.id,user.name,id).run();
      await db.prepare("INSERT INTO showroom_stand_inventory(item_name,cartela_type,head_color,stand_no,quantity,updated_by_id,updated_by_name,position_no,status,borrowed_to,out_at,due_at) VALUES(?,?,?,?,?,?,?,?,'outside',?,CURRENT_TIMESTAMP,?)").bind(row.item_name,row.cartela_type,row.head_color,row.stand_no,qty,user.id,user.name,row.position_no,sales,dueAt).run();
    }
    await audit("checkout","showroom_stand",id,row.item_name+" × "+qty+" — خرجت مع "+sales+" — من ستاند "+row.stand_no+" ترتيب "+row.position_no);
    return json({ok:true});
  }
  if (request.method === "POST" && path === "/api/showroom/stands/return") {
    if(!isFullManager && !["showroom","showroom_returns"].includes(user.role))return json({error:"غير مصرح"},403);
    const b=await request.json().catch(()=>({})),id=Number(b.id||0),row=await db.prepare("SELECT * FROM showroom_stand_inventory WHERE id=?").bind(id).first();
    if(!row||row.status!=="outside")return json({error:"الكارتلة ليست مسجلة خارج المعرض"},404);
    const existing=await db.prepare("SELECT id FROM showroom_stand_inventory WHERE status='in_stand' AND stand_no=? AND position_no=? AND item_name=? AND cartela_type=? AND head_color=? ORDER BY id LIMIT 1").bind(row.stand_no,row.position_no,row.item_name,row.cartela_type,row.head_color).first();
    if(existing){
      await db.prepare("UPDATE showroom_stand_inventory SET quantity=quantity+?,updated_by_id=?,updated_by_name=?,updated_at=CURRENT_TIMESTAMP WHERE id=?").bind(row.quantity,user.id,user.name,existing.id).run();
      await db.prepare("DELETE FROM showroom_stand_inventory WHERE id=?").bind(id).run();
    } else {
      await db.prepare("UPDATE showroom_stand_inventory SET status='in_stand',borrowed_to='',returned_at=CURRENT_TIMESTAMP,due_at='',overdue_notified_at='',updated_by_id=?,updated_by_name=?,updated_at=CURRENT_TIMESTAMP WHERE id=?").bind(user.id,user.name,id).run();
    }
    await db.prepare("UPDATE showroom_notifications SET resolved_at=CURRENT_TIMESTAMP WHERE stand_item_id=? AND resolved_at=''").bind(id).run();
    await audit("return","showroom_stand",id,row.item_name+" × "+row.quantity+" — رجعت إلى ستاند "+row.stand_no+" ترتيب "+row.position_no+" بعد خروجها مع "+row.borrowed_to);
    return json({ok:true,stand_no:Number(row.stand_no),position_no:Number(row.position_no)});
  }
  if (request.method === "GET" && path === "/api/salespeople") {
    const rows=(await db.prepare("SELECT name FROM salespeople WHERE active=1 ORDER BY id").all()).results||[];
    return json({salespeople:rows.map(x=>x.name)});
  }
  if (request.method === "GET" && path === "/api/warehouse/lots") {
    const lots=(await db.prepare("SELECT l.*,i.name AS item_name,i.sku,i.color FROM warehouse_lots l JOIN items i ON i.id=l.item_id ORDER BY l.id DESC LIMIT 500").all()).results||[];
    const events=(await db.prepare("SELECT e.*,i.name AS item_name,i.sku FROM warehouse_events e JOIN items i ON i.id=e.item_id ORDER BY e.id DESC LIMIT 500").all()).results||[];
    return json({lots,events});
  }
  if (request.method === "POST" && path === "/api/warehouse/inbound") {
    if(!["admin","warehouse"].includes(user.role)) return json({error:"غير مصرح"},403);
    const b=await request.json().catch(()=>({})), itemId=Number(b.item_id||0), type=clean(b.stock_type,40), permit=clean(b.permission_no,80), sales=clean(b.salesperson,100), movementDate=clean(b.movement_date,10), qty=num(b.quantity,NaN), cm=Math.floor(num(b.length_cm,0));
    if(!itemId||!["commercial_cartela","consumer_cartela","fabric_roll","cut_return"].includes(type)||!permit||!VALID_SALESPEOPLE.has(sales)||!/^\d{4}-\d{2}-\d{2}$/.test(movementDate)||(["fabric_roll","cut_return"].includes(type)?cm<=0:(!Number.isFinite(qty)||qty<=0))) return json({error:"أكمل الصنف والنوع ورقم الإذن والسيلز والكمية أو الطول"},400);
    const item=await db.prepare("SELECT * FROM items WHERE id=?").bind(itemId).first(); if(!item)return json({error:"الصنف غير موجود"},404);
    const r=await db.prepare("INSERT INTO warehouse_lots(item_id,stock_type,permission_no,salesperson,quantity,length_cm,created_by_id,created_by_name) VALUES(?,?,?,?,?,?,?,?)").bind(itemId,type,permit,sales,type==="fabric_roll"?0:qty,type==="fabric_roll"?cm:0,user.id,user.name).run(), lot=Number(r.meta?.last_row_id||0);
    await db.prepare("INSERT INTO warehouse_events(lot_id,item_id,event_type,quantity,length_cm,permission_no,salesperson,actor_id,actor_name,note) VALUES(?,?,'inbound',?,?,?,?,?,?,?,?)").bind(lot,itemId,qty||0,cm,permit,sales,user.id,user.name,"إذن دخول").run();
    if(type!=="fabric_roll"){const before=num(item.warehouse_qty),after=before+qty;await db.prepare("UPDATE items SET warehouse_qty=?,updated_at=CURRENT_TIMESTAMP WHERE id=?").bind(after,itemId).run();await db.prepare("INSERT INTO movements(item_id,type,qty,before_branch,after_branch,before_warehouse,after_warehouse,note,actor_email,actor_name) VALUES(?,'in_warehouse',?, ?, ?, ?, ?, ?, ?, ?)").bind(itemId,qty,item.branch_qty,item.branch_qty,before,after,"إذن "+permit+" — "+sales,user.email,user.name).run();}
    return json({ok:true,id:lot});
  }
  if (request.method === "POST" && path === "/api/warehouse/outbound") {
    if(!isFullManager && !["showroom","showroom_returns"].includes(user.role))return json({error:"غير مصرح"},403);
    const b=await request.json().catch(()=>({})), id=Number(b.lot_id||0), qty=num(b.quantity,NaN), permit=clean(b.permission_no,80), sales=clean(b.salesperson,100);
    const lot=await db.prepare("SELECT * FROM warehouse_lots WHERE id=?").bind(id).first();
    if(!lot||["fabric_roll","cut_return"].includes(lot.stock_type)||!Number.isFinite(qty)||qty<=0||qty>num(lot.quantity)||!permit||!sales)return json({error:"الكمية أو بيانات الصرف غير صحيحة"},400);
    const item=await db.prepare("SELECT * FROM items WHERE id=?").bind(lot.item_id).first();if(!item||num(item.warehouse_qty)<qty)return json({error:"رصيد المخزن غير كافٍ"},400);
    await db.prepare("UPDATE warehouse_lots SET quantity=quantity-?,updated_at=CURRENT_TIMESTAMP WHERE id=?").bind(qty,id).run();
    await db.prepare("UPDATE items SET warehouse_qty=warehouse_qty-?,updated_at=CURRENT_TIMESTAMP WHERE id=?").bind(qty,item.id).run();
    await db.prepare("INSERT INTO warehouse_events(lot_id,item_id,event_type,quantity,permission_no,salesperson,actor_id,actor_name,note) VALUES(?,?,'outbound',?,?,?,?,?,?)").bind(id,item.id,qty,permit,sales,user.id,user.name,clean(b.note,300)).run();
    await db.prepare("INSERT INTO movements(item_id,type,qty,before_branch,after_branch,before_warehouse,after_warehouse,note,actor_email,actor_name) VALUES(?,'sale_warehouse',?, ?, ?, ?, ?, ?, ?, ?)").bind(item.id,qty,item.branch_qty,item.branch_qty,item.warehouse_qty,item.warehouse_qty-qty,"إذن صرف "+permit+" — "+sales,user.email,user.name).run();return json({ok:true});
  }
  if (request.method === "POST" && path === "/api/warehouse/cut") {
    if(!isFullManager && !["showroom","showroom_returns"].includes(user.role))return json({error:"غير مصرح"},403);
    const b=await request.json().catch(()=>({})),id=Number(b.lot_id||0),cm=Math.floor(num(b.length_cm,0)),permit=clean(b.permission_no,80),sales=clean(b.salesperson,100);
    const lot=await db.prepare("SELECT * FROM warehouse_lots WHERE id=? AND stock_type IN ('fabric_roll','cut_return')").bind(id).first();
    if(!lot||cm<=0||cm>Number(lot.length_cm)||!permit||!sales)return json({error:"طول القص أو بيانات الإذن غير صحيحة"},400);
    const item=await db.prepare("SELECT * FROM items WHERE id=?").bind(lot.item_id).first();
    if(!item||num(item.warehouse_qty)+0.0001<cm/100)return json({error:"رصيد المخزن الإجمالي لا يكفي للقص؛ راجع رصيد الدفعات أولًا"},409);
    await db.prepare("UPDATE warehouse_lots SET length_cm=length_cm-?,updated_at=CURRENT_TIMESTAMP WHERE id=?").bind(cm,id).run();
    await db.prepare("UPDATE items SET warehouse_qty=MAX(0,warehouse_qty-?),updated_at=CURRENT_TIMESTAMP WHERE id=?").bind(cm/100,item.id).run();
    await db.prepare("INSERT INTO warehouse_events(lot_id,item_id,event_type,length_cm,permission_no,salesperson,actor_id,actor_name,note) VALUES(?,?,'cut',?,?,?,?,?,?)").bind(id,lot.item_id,cm,permit,sales,user.id,user.name,clean(b.note,300)).run();
    const rem=Number(lot.length_cm)-cm;return json({ok:true,remaining_cm:rem,remaining_m:Math.floor(rem/100),remaining_remainder_cm:rem%100});
  }
    if (request.method === "GET" && path === "/api/showroom/stands") {
    const items=(await db.prepare("SELECT * FROM showroom_stand_inventory ORDER BY stand_no,item_name").all()).results||[];return json({items});
  }
  if (request.method === "POST" && path === "/api/showroom/stands/save") {
    if(!isFullManager && !["showroom","showroom_returns"].includes(user.role))return json({error:"غير مصرح"},403);
    const b=await request.json().catch(()=>({})),name=clean(b.item_name,160),type=clean(b.cartela_type,20),head=clean(b.head_color,20),stand=Number(b.stand_no),qty=Math.floor(num(b.quantity,1));
    if(!name||!["cardboard","leather"].includes(type)||!["cream","brown","black"].includes(head)||stand<1||stand>11||qty<1)return json({error:"راجع بيانات الكارتلة"},400);
    await db.prepare("INSERT INTO showroom_stand_inventory(item_name,cartela_type,head_color,stand_no,quantity,updated_by_id,updated_by_name) VALUES(?,?,?,?,?,?,?)").bind(name,type,head,stand,qty,user.id,user.name).run();await audit("add","showroom_stand",stand,name+" × "+qty);return json({ok:true});
  }
  if (request.method === "POST" && path === "/api/showroom/stands/remove") {
    if(!isFullManager && !["showroom","showroom_returns"].includes(user.role))return json({error:"غير مصرح"},403);
    const b=await request.json().catch(()=>({})),id=Number(b.id||0),qty=Math.floor(num(b.quantity,0)),reason=clean(b.reason,200),row=await db.prepare("SELECT * FROM showroom_stand_inventory WHERE id=?").bind(id).first();
    if(!row||qty<=0||qty>Number(row.quantity)||!reason)return json({error:"حدد الكارتلة والكمية وسبب الإزالة"},400);
    await db.prepare("UPDATE showroom_stand_inventory SET quantity=quantity-?,updated_at=CURRENT_TIMESTAMP,updated_by_id=?,updated_by_name=? WHERE id=?").bind(qty,user.id,user.name,id).run();await audit("remove","showroom_stand",id,reason+" — "+qty);return json({ok:true});
  }
    if (request.method === "GET" && path === "/api/audit") {
    if (!isFullManager) return json({error:"غير مصرح"},403);
    const rows = (await db.prepare("SELECT * FROM audit_logs ORDER BY id DESC LIMIT 250").all()).results || [];
    return json({logs:rows});
  }

  if (request.method === "POST" && path === "/api/users/save") {
    if (!isFullManager) return json({ error: "إدارة الحسابات متاحة للأدمن ومدير الاستوك فقط" }, 403);
    const body = await request.json().catch(() => ({}));
    const username = clean(body.username || body.email, 80).toLowerCase();
    const email = (username.includes("@") ? username : username + "@stockcontrol.local").toLowerCase();
    const name = clean(body.name, 100);
    const role = clean(body.role, 20);
    const password = String(body.password || "");
    const active = body.active === false || body.active === 0 ? 0 : 1;
    if (!username || !/^[a-z0-9._-]+(?:@[a-z0-9.-]+)?$/.test(username) || !name || !VALID_ROLES.has(role)) return json({ error: "أدخل اسم مستخدم صحيح والاسم والدور" }, 400);

    const existing = await db.prepare("SELECT id FROM users WHERE lower(email)=?").bind(email).first();
    if (existing) {
      if (password && password.length < 6) return json({ error: "كلمة المرور يجب أن تكون 6 أحرف على الأقل" }, 400);
      const passwordHash = password ? await hashPassword(password) : "";
      const baseRole = ["admin","branch","warehouse"].includes(role) ? role : "warehouse";
      await db.prepare("UPDATE users SET name=?, role=?, active=?, password_hash=CASE WHEN ?<>'' THEN ? ELSE password_hash END WHERE id=?")
        .bind(name, baseRole, active, passwordHash, passwordHash, existing.id).run();
      await db.prepare("INSERT INTO user_security(user_id,must_change_password,assigned_role) VALUES(?,?,?) ON CONFLICT(user_id) DO UPDATE SET must_change_password=CASE WHEN excluded.must_change_password=1 THEN 1 ELSE user_security.must_change_password END, assigned_role=excluded.assigned_role")
        .bind(existing.id, password ? 1 : 0, role).run();
      if (password || !active) await db.prepare("DELETE FROM sessions WHERE user_id=?").bind(existing.id).run();
      await audit("update","user",existing.id,"تحديث حساب "+email+" — الدور: "+role+" — "+(active?"نشط":"موقوف")+(password?" — إعادة تعيين كلمة المرور":""));
      return json({ ok: true, id: Number(existing.id) });
    }
    if (password.length < 6) return json({ error: "كلمة المرور للحساب الجديد يجب أن تكون 6 أحرف على الأقل" }, 400);
    const baseRole = ["admin","branch","warehouse"].includes(role) ? role : "warehouse";
    const res = await db.prepare("INSERT INTO users(email, name, role, password_hash, active) VALUES(?,?,?,?,?)")
      .bind(email, name, baseRole, await hashPassword(password), active).run();
    const newUserId = Number(res.meta?.last_row_id || 0);
    if (newUserId) await db.prepare("INSERT INTO user_security(user_id,must_change_password,assigned_role) VALUES(?,1,?)").bind(newUserId,role).run();
    await audit("create","user",newUserId,"إنشاء حساب "+email+" — الدور: "+role);
    return json({ ok: true, id: newUserId });
  }

  return json({ error: "المسار غير موجود" }, 404);
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    try {
      if (url.pathname.startsWith("/api/")) return await handleApiRequest(request, env);
      if (!env?.ASSETS?.fetch) return json({error:"ملفات الواجهة غير متاحة: ASSETS binding غير مربوط"},503);
      return await env.ASSETS.fetch(request);
    } catch (error) {
      console.error("StockControl request failed", url.pathname, error?.stack || error);
      return json({error:"حدث خطأ غير متوقع"},500);
    }
  },
  async scheduled(event, env, ctx) {
    ctx.waitUntil(processShowroomOverdue(env));
  }
};

async function processShowroomOverdue(env) {
  const db=env?.DB;
  if(!db)return;
  await ensureSchema(db,env);
  const due=(await db.prepare("SELECT id,item_name,quantity,borrowed_to,stand_no,due_at FROM showroom_stand_inventory WHERE status='outside' AND due_at<>'' AND overdue_notified_at='' AND datetime(due_at)<=datetime('now')").all()).results||[];
  if(!due.length)return;
  const recipients=(await db.prepare("SELECT u.id,u.name FROM users u JOIN user_security s ON s.user_id=u.id WHERE u.active=1 AND s.assigned_role IN ('showroom','showroom_returns')").all()).results||[];
  for(const item of due){
    const changed=await db.prepare("UPDATE showroom_stand_inventory SET overdue_notified_at=CURRENT_TIMESTAMP WHERE id=? AND status='outside' AND overdue_notified_at=''").bind(item.id).run();
    if(Number(changed.meta?.changes||0)!==1)continue;
    for(const recipient of recipients){
      const title="كارتلة متأخرة عن موعد الإرجاع";
      const body=item.item_name+" × "+item.quantity+" — مع "+item.borrowed_to+" — ستاند "+item.stand_no+" — كان موعد الإرجاع "+item.due_at;
      await db.prepare("INSERT OR IGNORE INTO showroom_notifications(user_id,stand_item_id,title,body) VALUES(?,?,?,?)").bind(recipient.id,item.id,title,body).run();
      const subs=(await db.prepare("SELECT endpoint,p256dh,auth FROM showroom_push_subscriptions WHERE user_id=?").bind(recipient.id).all()).results||[];
      for(const sub of subs){
        try { await sendWebPush(sub,{title,body,url:"/"} ,env); }
        catch(err){
          console.error("Showroom push failed",err?.message||err);
          if(err?.status===404||err?.status===410)await db.prepare("DELETE FROM showroom_push_subscriptions WHERE endpoint=?").bind(sub.endpoint).run();
        }
      }
    }
  }
}

async function sendWebPush(subscription,payload,env) {
  if(!env?.VAPID_PRIVATE_JWK) return;
  const enc=new TextEncoder(), b64u=s=>Uint8Array.from(atob(s.replace(/-/g,"+").replace(/_/g,"/")+"===".slice((s.length+3)%4)),c=>c.charCodeAt(0));
  const toB64u=bytes=>btoa(String.fromCharCode(...new Uint8Array(bytes))).replace(/\+/g,"-").replace(/\//g,"_").replace(/=+$/,"");
  const concat=(...parts)=>{const out=new Uint8Array(parts.reduce((n,p)=>n+p.length,0));let o=0;for(const p of parts){out.set(p,o);o+=p.length;}return out;};
  const hkdf=async(ikm,salt,info,len)=>{const key=await crypto.subtle.importKey("raw",ikm,"HKDF",false,["deriveBits"]);return new Uint8Array(await crypto.subtle.deriveBits({name:"HKDF",hash:"SHA-256",salt,info},key,len*8));};
  const clientKey=b64u(subscription.p256dh),auth=b64u(subscription.auth);
  const clientPub=await crypto.subtle.importKey("raw",clientKey,{name:"ECDH",namedCurve:"P-256"},false,[]);
  const serverPair=await crypto.subtle.generateKey({name:"ECDH",namedCurve:"P-256"},true,["deriveBits"]);
  const serverPub=new Uint8Array(await crypto.subtle.exportKey("raw",serverPair.publicKey));
  const shared=new Uint8Array(await crypto.subtle.deriveBits({name:"ECDH",public:clientPub},serverPair.privateKey,256));
  const ikm=await hkdf(shared,auth,concat(enc.encode("WebPush: info\0"),clientKey,serverPub),32);
  const salt=crypto.getRandomValues(new Uint8Array(16));
  const cek=await hkdf(ikm,salt,enc.encode("Content-Encoding: aes128gcm\0"),16);
  const nonce=await hkdf(ikm,salt,enc.encode("Content-Encoding: nonce\0"),12);
  const plain=concat(enc.encode(JSON.stringify(payload)),new Uint8Array([2]));
  const aes=await crypto.subtle.importKey("raw",cek,{name:"AES-GCM"},false,["encrypt"]);
  const cipher=new Uint8Array(await crypto.subtle.encrypt({name:"AES-GCM",iv:nonce},aes,plain));
  const header=new Uint8Array(21+serverPub.length);header.set(salt,0);new DataView(header.buffer).setUint32(16,4096);header[20]=serverPub.length;header.set(serverPub,21);
  const body=concat(header,cipher);
  const jwk=JSON.parse(env.VAPID_PRIVATE_JWK);
  const signingKey=await crypto.subtle.importKey("jwk",jwk,{name:"ECDSA",namedCurve:"P-256"},false,["sign"]);
  const aud=new URL(subscription.endpoint).origin;
  const encPart=o=>toB64u(enc.encode(JSON.stringify(o)));
  const unsigned=encPart({typ:"JWT",alg:"ES256"})+"."+encPart({aud,exp:Math.floor(Date.now()/1000)+43200,sub:"mailto:admin@stockcontrol.local"});
  const sig=await crypto.subtle.sign({name:"ECDSA",hash:"SHA-256"},signingKey,enc.encode(unsigned));
  const jwt=unsigned+"."+toB64u(sig);
  const publicKey=env.VAPID_PUBLIC_KEY;
  const response=await fetch(subscription.endpoint,{method:"POST",headers:{Authorization:"vapid t="+jwt+", k="+publicKey,"Content-Encoding":"aes128gcm","Content-Type":"application/octet-stream","TTL":"86400"},body});
  if(!response.ok){const e=new Error("Push endpoint returned "+response.status);e.status=response.status;throw e;}
}
