const ADMIN_USER = "空灵不是纪";
const ADMIN_PASS = "songyuze875619";
const ADMIN_EMAIL_FALLBACK = "songyuzessss@163.com";
const SITE_NAME = "宋雨泽下载站";

const enc = new TextEncoder();

function corsHeaders(env, req) {
  const origin = req.headers.get("Origin") || "";
  const allowed = String((env && env.ALLOWED_ORIGIN) || "*").trim();
  let ao = "*";
  if (allowed !== "*") {
    const list = allowed.split(",").map(function (s) { return s.trim(); }).filter(Boolean);
    ao = list.indexOf(origin) >= 0 ? origin : (list[0] || "*");
  }
  return {
    "Access-Control-Allow-Origin": ao,
    "Access-Control-Allow-Methods": "GET,POST,OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, Authorization, Accept",
    "Access-Control-Max-Age": "86400",
    "Vary": "Origin"
  };
}

function json(env, req, data, status) {
  const h = corsHeaders(env, req);
  h["content-type"] = "application/json; charset=utf-8";
  h["cache-control"] = "no-store";
  return new Response(JSON.stringify(data), {
    status: status || 200,
    headers: h
  });
}

function bytesToHex(buf) {
  let s = "";
  const b = new Uint8Array(buf);
  for (let i = 0; i < b.length; i++) s += b[i].toString(16).padStart(2, "0");
  return s;
}

function randHex(n) {
  const b = new Uint8Array(n || 16);
  crypto.getRandomValues(b);
  return bytesToHex(b);
}

async function sha256(str) {
  const d = await crypto.subtle.digest("SHA-256", enc.encode(str));
  return bytesToHex(d);
}

async function hashPass(pass, salt) {
  return sha256(salt + ":" + pass);
}

async function hmacHex(str, secret) {
  const key = await crypto.subtle.importKey(
    "raw",
    enc.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const sig = await crypto.subtle.sign("HMAC", key, enc.encode(str));
  return bytesToHex(sig);
}

function tokenSecret(env) {
  return (env && env.TOKEN_SECRET) || "songyuze-secret";
}

async function makeToken(user, env) {
  const exp = Date.now() + 7 * 24 * 3600 * 1000;
  const payload = user.id + "." + exp;
  const sig = await hmacHex(payload, tokenSecret(env));
  return payload + "." + sig;
}

async function getAuth(req, env) {
  const auth = req.headers.get("Authorization") || "";
  if (auth.indexOf("Bearer ") !== 0) return null;
  const token = auth.slice(7).trim();
  const parts = token.split(".");
  if (parts.length !== 3) return null;
  const uid = Number(parts[0]);
  const exp = Number(parts[1]);
  if (!uid || !exp || exp < Date.now()) return null;
  const sig = await hmacHex(uid + "." + exp, tokenSecret(env));
  if (sig !== parts[2]) return null;
  const user = await env.DB_USERS.prepare(
    "SELECT id, username, role, email, banned, created_at FROM users WHERE id = ?"
  ).bind(uid).first();
  if (!user || user.banned) return null;
  return user;
}

let initPromise = null;

async function ensureInit(env) {
  if (initPromise) return initPromise;

  initPromise = (async function () {
    await env.DB_USERS.prepare(
      "CREATE TABLE IF NOT EXISTS users (" +
      "id INTEGER PRIMARY KEY AUTOINCREMENT," +
      "username TEXT UNIQUE NOT NULL," +
      "password_hash TEXT NOT NULL," +
      "salt TEXT NOT NULL," +
      "role TEXT NOT NULL DEFAULT 'user'," +
      "email TEXT DEFAULT ''," +
      "banned INTEGER NOT NULL DEFAULT 0," +
      "created_at INTEGER NOT NULL)"
    ).run();

    await env.DB_USERS.prepare(
      "CREATE TABLE IF NOT EXISTS reports (" +
      "id INTEGER PRIMARY KEY AUTOINCREMENT," +
      "link_id INTEGER," +
      "link_name TEXT DEFAULT ''," +
      "reason TEXT NOT NULL," +
      "detail TEXT DEFAULT ''," +
      "reporter TEXT DEFAULT 'anonymous'," +
      "contact TEXT DEFAULT ''," +
      "mailed INTEGER NOT NULL DEFAULT 0," +
      "created_at INTEGER NOT NULL)"
    ).run();

    await env.DB_LINKS.prepare(
      "CREATE TABLE IF NOT EXISTS links (" +
      "id INTEGER PRIMARY KEY AUTOINCREMENT," +
      "name TEXT NOT NULL," +
      "url TEXT NOT NULL," +
      "uploader_id INTEGER NOT NULL," +
      "uploader_name TEXT NOT NULL," +
      "downloads INTEGER NOT NULL DEFAULT 0," +
      "status TEXT NOT NULL DEFAULT 'approved'," +
      "created_at INTEGER NOT NULL)"
    ).run();

    const admin = await env.DB_USERS.prepare(
      "SELECT id, role FROM users WHERE username = ?"
    ).bind(ADMIN_USER).first();

    if (!admin) {
      const salt = randHex(16);
      const hash = await hashPass(ADMIN_PASS, salt);
      await env.DB_USERS.prepare(
        "INSERT OR IGNORE INTO users (username, password_hash, salt, role, email, created_at) VALUES (?, ?, ?, 'admin', ?, ?)"
      ).bind(
        ADMIN_USER,
        hash,
        salt,
        env.ADMIN_EMAIL || ADMIN_EMAIL_FALLBACK,
        Date.now()
      ).run();
    } else if (admin.role !== "admin") {
      await env.DB_USERS.prepare(
        "UPDATE users SET role = 'admin' WHERE id = ?"
      ).bind(admin.id).run();
    }
  })().catch(function (e) {
    initPromise = null;
    throw e;
  });

  return initPromise;
}

function clean(v, max) {
  return String(v == null ? "" : v)
    .replace(/[\x00-\x1f]/g, "")
    .trim()
    .slice(0, max || 200);
}

function validUrl(u) {
  u = String(u || "").trim();
  if (!u || u.length > 1500) return false;
  return /^(https?:\/\/|magnet:\?|ed2k:\/\/|thunder:\/\/|ftp:\/\/)/i.test(u);
}

async function sendMail(env, report) {
  const email = env.ADMIN_EMAIL || ADMIN_EMAIL_FALLBACK;
  try {
    const r = await fetch("https://formsubmit.co/ajax/" + encodeURIComponent(email), {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "Accept": "application/json"
      },
      body: JSON.stringify({
        _subject: "[" + SITE_NAME + "举报] " + (report.link_name || "未知链接"),
        _template: "table",
        _captcha: "false",
        link_id: report.link_id || "",
        link_name: report.link_name || "",
        reason: report.reason,
        detail: report.detail || "",
        reporter: report.reporter || "",
        contact: report.contact || ""
      })
    });
    return r.ok;
  } catch (e) {
    return false;
  }
}

export default {
  async fetch(req, env) {
    try {
      const url = new URL(req.url);
      const path = url.pathname;

      if (req.method === "OPTIONS") {
        return new Response(null, { status: 204, headers: corsHeaders(env, req) });
      }

      if (req.method === "GET" && path === "/api/health") {
        return json(env, req, {
          ok: true,
          site: SITE_NAME,
          d1_users: !!env.DB_USERS,
          d1_links: !!env.DB_LINKS
        });
      }

      const isApi = path === "/api" || path.indexOf("/api/") === 0;
      const isDownload = path.indexOf("/d/") === 0;

      if (isApi || isDownload) {
        if (!env.DB_USERS || !env.DB_LINKS) {
          return json(env, req, { error: "D1 未绑定：需要 DB_USERS 和 DB_LINKS" }, 500);
        }
        await ensureInit(env);
      }

      if (req.method === "POST" && path === "/api/auth/register") {
        const body = await req.json().catch(function () { return null; });
        if (!body) return json(env, req, { error: "无效 JSON" }, 400);

        const username = clean(body.username, 24);
        const password = String(body.password || "");
        const email = clean(body.email, 80);

        if (!/^[\u4e00-\u9fa5A-Za-z0-9_]{2,24}$/.test(username)) {
          return json(env, req, { error: "用户名需为2-24位中文、字母、数字或下划线" }, 400);
        }
        if (password.length < 6 || password.length > 72) {
          return json(env, req, { error: "密码需为6-72位" }, 400);
        }
        if (username === ADMIN_USER) {
          return json(env, req, { error: "该用户名为管理员保留" }, 400);
        }

        const exists = await env.DB_USERS.prepare(
          "SELECT id FROM users WHERE username = ?"
        ).bind(username).first();
        if (exists) return json(env, req, { error: "用户名已存在" }, 409);

        const salt = randHex(16);
        const hash = await hashPass(password, salt);
        const r = await env.DB_USERS.prepare(
          "INSERT INTO users (username, password_hash, salt, role, email, created_at) VALUES (?, ?, ?, 'user', ?, ?)"
        ).bind(username, hash, salt, email, Date.now()).run();

        const user = {
          id: r.meta.last_row_id,
          username: username,
          role: "user",
          email: email
        };
        return json(env, req, { ok: true, token: await makeToken(user, env), user: user });
      }

      if (req.method === "POST" && path === "/api/auth/login") {
        const body = await req.json().catch(function () { return null; });
        if (!body) return json(env, req, { error: "无效 JSON" }, 400);

        const username = clean(body.username, 24);
        const password = String(body.password || "");

        let row = await env.DB_USERS.prepare(
          "SELECT id, username, password_hash, salt, role, email, banned, created_at FROM users WHERE username = ?"
        ).bind(username).first();

        let okPass = false;

        if (row) {
          const h = await hashPass(password, row.salt);
          if (h === row.password_hash) okPass = true;
        }

        const isDefaultAdmin = username === ADMIN_USER && password === ADMIN_PASS;

        if (!okPass && isDefaultAdmin) {
          if (!row) {
            const salt = randHex(16);
            const hash = await hashPass(password, salt);
            const r = await env.DB_USERS.prepare(
              "INSERT INTO users (username, password_hash, salt, role, email, created_at) VALUES (?, ?, ?, 'admin', ?, ?)"
            ).bind(ADMIN_USER, hash, salt, env.ADMIN_EMAIL || ADMIN_EMAIL_FALLBACK, Date.now()).run();
            row = {
              id: r.meta.last_row_id,
              username: ADMIN_USER,
              role: "admin",
              email: env.ADMIN_EMAIL || ADMIN_EMAIL_FALLBACK,
              banned: 0,
              created_at: Date.now()
            };
          } else {
            const salt = randHex(16);
            const hash = await hashPass(password, salt);
            await env.DB_USERS.prepare(
              "UPDATE users SET password_hash = ?, salt = ?, role = 'admin' WHERE id = ?"
            ).bind(hash, salt, row.id).run();
            row.role = "admin";
          }
          okPass = true;
        }

        if (!row || !okPass) {
          return json(env, req, { error: "用户名或密码错误" }, 401);
        }
        if (row.banned) {
          return json(env, req, { error: "该账户已被封禁" }, 403);
        }

        const user = {
          id: row.id,
          username: row.username,
          role: row.role,
          email: row.email,
          created_at: row.created_at
        };
        return json(env, req, { ok: true, token: await makeToken(user, env), user: user });
      }

      if (req.method === "GET" && path === "/api/auth/me") {
        const user = await getAuth(req, env);
        return json(env, req, { user: user || null });
      }

      if (req.method === "GET" && path === "/api/links") {
        const q = clean(url.searchParams.get("q") || "", 80);
        let sql = "SELECT id, name, url, uploader_name, downloads, created_at FROM links WHERE status = 'approved'";
        const params = [];

        if (q) {
          sql += " AND (name LIKE ? OR uploader_name LIKE ?)";
          const like = "%" + q + "%";
          params.push(like, like);
        }

        sql += " ORDER BY created_at DESC LIMIT 200";

        const stmt = env.DB_LINKS.prepare(sql);
        const res = params.length ? await stmt.bind(...params).all() : await stmt.all();

        return json(env, req, { links: res.results || [] });
      }

      if (req.method === "POST" && path === "/api/links") {
        const user = await getAuth(req, env);
        if (!user) return json(env, req, { error: "请先登录再上传链接" }, 401);

        const body = await req.json().catch(function () { return null; });
        if (!body) return json(env, req, { error: "无效 JSON" }, 400);

        const name = clean(body.name, 120);
        const linkUrl = String(body.url || "").trim();

        if (!name) return json(env, req, { error: "请填写文件名称" }, 400);
        if (!validUrl(linkUrl)) return json(env, req, { error: "下载地址格式不正确" }, 400);

        const dup = await env.DB_LINKS.prepare(
          "SELECT id FROM links WHERE url = ? AND status = 'approved'"
        ).bind(linkUrl).first();
        if (dup) return json(env, req, { error: "这个下载地址已经存在" }, 409);

        const now = Date.now();
        const r = await env.DB_LINKS.prepare(
          "INSERT INTO links (name, url, uploader_id, uploader_name, downloads, status, created_at) VALUES (?, ?, ?, ?, 0, 'approved', ?)"
        ).bind(name, linkUrl, user.id, user.username, now).run();

        return json(env, req, {
          ok: true,
          link: {
            id: r.meta.last_row_id,
            name: name,
            url: linkUrl,
            uploader_name: user.username,
            downloads: 0,
            created_at: now
          }
        });
      }

      if (req.method === "GET" && isDownload) {
        const id = Number(path.slice(3));
        if (!Number.isInteger(id) || id <= 0) {
          return new Response("404 Not Found", { status: 404 });
        }

        const row = await env.DB_LINKS.prepare(
          "SELECT id, url, status FROM links WHERE id = ?"
        ).bind(id).first();

        if (!row || row.status !== "approved") {
          return new Response("404 Not Found", { status: 404 });
        }

        await env.DB_LINKS.prepare(
          "UPDATE links SET downloads = downloads + 1 WHERE id = ?"
        ).bind(id).run();

        return new Response(null, {
          status: 302,
          headers: { Location: row.url, "Cache-Control": "no-store" }
        });
      }

      if (req.method === "POST" && path === "/api/reports") {
        const body = await req.json().catch(function () { return null; });
        if (!body) return json(env, req, { error: "无效 JSON" }, 400);

        const user = await getAuth(req, env);
        const linkId = body.link_id ? Number(body.link_id) : null;
        let linkName = clean(body.link_name, 120);
        const reason = clean(body.reason, 80);
        const detail = clean(body.detail, 1000);
        const contact = clean(body.contact, 120);
        const reporter = user ? user.username : (clean(body.reporter, 40) || "anonymous");

        if (!reason) return json(env, req, { error: "请填写举报原因" }, 400);
        if (!linkId && !linkName) return json(env, req, { error: "缺少被举报链接信息" }, 400);

        if (linkId) {
          if (!Number.isInteger(linkId) || linkId <= 0) {
            return json(env, req, { error: "无效链接 ID" }, 400);
          }
          const lr = await env.DB_LINKS.prepare(
            "SELECT name FROM links WHERE id = ?"
          ).bind(linkId).first();
          if (!lr) return json(env, req, { error: "被举报链接不存在" }, 404);
          linkName = lr.name;
        }

        const now = Date.now();
        const r = await env.DB_USERS.prepare(
          "INSERT INTO reports (link_id, link_name, reason, detail, reporter, contact, mailed, created_at) VALUES (?, ?, ?, ?, ?, ?, 0, ?)"
        ).bind(linkId, linkName, reason, detail, reporter, contact, now).run();

        const report = {
          id: r.meta.last_row_id,
          link_id: linkId,
          link_name: linkName,
          reason: reason,
          detail: detail,
          reporter: reporter,
          contact: contact,
          created_at: now
        };

        const mailed = await sendMail(env, report);
        if (mailed) {
          await env.DB_USERS.prepare(
            "UPDATE reports SET mailed = 1 WHERE id = ?"
          ).bind(report.id).run();
        }

        return json(env, req, { ok: true, id: report.id, mail_sent: mailed });
      }

      if (isApi && path.indexOf("/api/admin/") === 0) {
        const admin = await getAuth(req, env);
        if (!admin || admin.role !== "admin") {
          return json(env, req, { error: "需要管理员权限" }, 403);
        }

        if (req.method === "GET" && path === "/api/admin/overview") {
          const u = await env.DB_USERS.prepare("SELECT COUNT(*) AS c FROM users").first();
          const l = await env.DB_LINKS.prepare("SELECT COUNT(*) AS c FROM links").first();
          const h = await env.DB_LINKS.prepare("SELECT COUNT(*) AS c FROM links WHERE status='hidden'").first();
          const d = await env.DB_LINKS.prepare("SELECT COALESCE(SUM(downloads),0) AS c FROM links").first();
          const r = await env.DB_USERS.prepare("SELECT COUNT(*) AS c FROM reports").first();
          return json(env, req, {
            users: Number(u.c || 0),
            links: Number(l.c || 0),
            hidden: Number(h.c || 0),
            downloads: Number(d.c || 0),
            reports: Number(r.c || 0)
          });
        }

        if (req.method === "GET" && path === "/api/admin/users") {
          const res = await env.DB_USERS.prepare(
            "SELECT id, username, role, email, banned, created_at FROM users ORDER BY id DESC LIMIT 300"
          ).all();
          return json(env, req, { users: res.results || [] });
        }

        if (req.method === "GET" && path === "/api/admin/links") {
          const res = await env.DB_LINKS.prepare(
            "SELECT id, name, url, uploader_name, downloads, status, created_at FROM links ORDER BY created_at DESC LIMIT 300"
          ).all();
          return json(env, req, { links: res.results || [] });
        }

        if (req.method === "GET" && path === "/api/admin/reports") {
          const res = await env.DB_USERS.prepare(
            "SELECT * FROM reports ORDER BY created_at DESC LIMIT 300"
          ).all();
          return json(env, req, { reports: res.results || [] });
        }

        if (req.method === "POST" && path.indexOf("/api/admin/links/") === 0) {
          const id = Number(path.split("/").pop());
          const body = await req.json().catch(function () { return null; });
          const action = body && body.action;
          if (!Number.isInteger(id) || id <= 0) return json(env, req, { error: "无效链接 ID" }, 400);
          if (action === "hide") {
            await env.DB_LINKS.prepare("UPDATE links SET status='hidden' WHERE id=?").bind(id).run();
          } else if (action === "show") {
            await env.DB_LINKS.prepare("UPDATE links SET status='approved' WHERE id=?").bind(id).run();
          } else if (action === "delete") {
            await env.DB_LINKS.prepare("DELETE FROM links WHERE id=?").bind(id).run();
          } else {
            return json(env, req, { error: "未知操作" }, 400);
          }
          return json(env, req, { ok: true });
        }

        if (req.method === "POST" && path.indexOf("/api/admin/users/") === 0) {
          const id = Number(path.split("/").pop());
          const body = await req.json().catch(function () { return null; });
          const action = body && body.action;
          if (!Number.isInteger(id) || id <= 0) return json(env, req, { error: "无效用户 ID" }, 400);

          const target = await env.DB_USERS.prepare(
            "SELECT id, username, role FROM users WHERE id=?"
          ).bind(id).first();
          if (!target) return json(env, req, { error: "用户不存在" }, 404);

          if (action === "ban") {
            await env.DB_USERS.prepare("UPDATE users SET banned=1 WHERE id=?").bind(id).run();
          } else if (action === "unban") {
            await env.DB_USERS.prepare("UPDATE users SET banned=0 WHERE id=?").bind(id).run();
          } else if (action === "delete") {
            await env.DB_USERS.prepare("DELETE FROM users WHERE id=?").bind(id).run();
          } else if (action === "make_admin") {
            await env.DB_USERS.prepare("UPDATE users SET role='admin' WHERE id=?").bind(id).run();
          } else if (action === "make_user") {
            await env.DB_USERS.prepare("UPDATE users SET role='user' WHERE id=?").bind(id).run();
          } else {
            return json(env, req, { error: "未知操作" }, 400);
          }
          return json(env, req, { ok: true });
        }

        return json(env, req, { error: "Not Found" }, 404);
      }

      if (isApi) {
        return json(env, req, { error: "Not Found" }, 404);
      }

      return new Response("Not Found", { status: 404 });
    } catch (e) {
      return json(env, req, { error: String((e && e.message) || e) }, 500);
    }
  }
};