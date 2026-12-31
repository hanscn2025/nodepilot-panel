// NodePilot 控制面：面板 + API + 订阅（Cloudflare Worker + D1）
//
// 环境：
//   DB                  D1 绑定（唯一必需的配置；表结构在第一次请求时自动建好）
//   ADMIN_PASSWORD_HASH 可选 secret，格式 "pbkdf2:<迭代次数>:<salt hex>:<hash hex>"。不设时第一次打开面板让用户设密码
//   SESSION_SECRET      可选 secret；不设时自动生成并存进 D1

import CHANGELOG from "./changelog.js";
import UI from "./ui.html";
import SUB_PAGE from "./sub.html";
import AGENT from "../../agent/agent.py";
import INSTALL from "../../agent/install.sh";
import SCHEMA from "../schema.sql";

const CF_PORTS = [2053, 2083, 2087, 2096, 8443];
const CF_RANGES = ["104.16.0.0/13", "104.24.0.0/14", "172.64.0.0/13", "188.114.96.0/20", "190.93.240.0/20",
  "173.245.48.0/20", "141.101.64.0/18", "108.162.192.0/18"];
const ipNum = (ip) => ip.split(".").reduce((a, x) => a * 256 + +x, 0);
const inCf = (ip) => ip4.test(ip) && CF_RANGES.some((c) => { const [b, m] = c.split("/"); return Math.floor(ipNum(ip) / 2 ** (32 - m)) === Math.floor(ipNum(b) / 2 ** (32 - m)); });
// 版本：面板版本写在这里；agent 最新版本从打包进来的 agent.py 里读
const PANEL_VERSION = "0.48.0";
const AGENT_LATEST = (AGENT.match(/^VERSION = "([\d.]+)"/m) || [])[1] || "0";
const XRAY_GOOD = (AGENT.match(/^XRAY_GOOD = "([\d.]+)"/m) || [])[1] || "";   // 推荐内核，同样从 agent.py 里读
const AGENT_SELF_UPGRADE = "0.14.0";   // 从这个版本起 agent 认识 upgrade 动作
// 公开版仓库（导出时替换）。还是占位符 = 自己用 wrangler 部署的私有版，不检查更新
const UPSTREAM = "hanscn2025/nodepilot-panel";
const verLt = (a, b) => { const x = String(a).split(".").map(Number), y = String(b).split(".").map(Number);
  for (let i = 0; i < 3; i++) { if ((x[i] || 0) !== (y[i] || 0)) return (x[i] || 0) < (y[i] || 0); } return false; };
const SS_METHOD = "2022-blake3-aes-128-gcm";
const ssKey = () => btoa(String.fromCharCode(...crypto.getRandomValues(new Uint8Array(16))));  // 2022 系列要求 16 字节密钥的 base64
const SESSION_TTL = 7 * 24 * 3600 * 1000;
const enc = new TextEncoder();

/* ---------------- 工具 ---------------- */
const now = () => Date.now();
const json = (data, status = 200, headers = {}) =>
  new Response(JSON.stringify(data), { status, headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store", ...headers } });
const bad = (msg, status = 400) => json({ error: msg }, status);
const hex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
const unhex = (s) => new Uint8Array(s.match(/../g).map((h) => parseInt(h, 16)));
function rand(n = 24) {
  const b = crypto.getRandomValues(new Uint8Array(n));
  return btoa(String.fromCharCode(...b)).replace(/\+/g, "x").replace(/\//g, "y").replace(/=+$/, "");
}
const randHex = (n) => hex(crypto.getRandomValues(new Uint8Array(n)));
const randInt = (lo, hi) => lo + (crypto.getRandomValues(new Uint32Array(1))[0] % (hi - lo + 1));
async function sha256(s) { return hex(await crypto.subtle.digest("SHA-256", enc.encode(s))); }
async function hmac(key, msg) {
  const k = await crypto.subtle.importKey("raw", enc.encode(key), { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return hex(await crypto.subtle.sign("HMAC", k, enc.encode(msg)));
}
function safeEq(a, b) {
  if (a.length !== b.length) return false;
  let r = 0;
  for (let i = 0; i < a.length; i++) r |= a.charCodeAt(i) ^ b.charCodeAt(i);
  return r === 0;
}
async function pbkdf2(pw, saltHex, iter) {
  const k = await crypto.subtle.importKey("raw", enc.encode(pw), "PBKDF2", false, ["deriveBits"]);
  return hex(await crypto.subtle.deriveBits({ name: "PBKDF2", hash: "SHA-256", salt: unhex(saltHex), iterations: iter }, k, 256));
}
async function makePwHash(pw) {
  const salt = randHex(16), iter = 100000;
  return `pbkdf2:${iter}:${salt}:${await pbkdf2(pw, salt, iter)}`;
}
async function checkPw(pw, stored) {
  const [alg, iter, salt, h] = (stored || "").split(":");
  if (alg !== "pbkdf2" || !h) return false;
  return safeEq(await pbkdf2(pw, salt, +iter), h);
}
function b64(s) {
  let bin = "";
  enc.encode(s).forEach((b) => (bin += String.fromCharCode(b)));
  return btoa(bin);
}
const ip4 = /^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$/;

// 出口代理（SOCKS5 或 HTTP）：支持 socks5://、http:// 开头的链接，不带协议的按 SOCKS5：主机:端口:用户:密码、用户:密码@主机:端口、主机:端口
const hostRe = /^(?:[a-z0-9-]+\.)+[a-z0-9-]+$/i;
const PROXY_HINT = "格式不对，支持 socks5://用户:密码@IP:端口、http://用户:密码@IP:端口 或 IP:端口:用户:密码";
function parseProxy(str) {
  let t = String(str || "").trim(), host, port, user = "", pass = "", proto = "socks";
  const dec = (x) => { try { return decodeURIComponent(x || ""); } catch { return x; } };   // 密码里直接写了 % 的原样保留
  const m = t.match(/^(socks(?:5h?)?|http):\/\/(?:([^:@]*)(?::(.*))?@)?([^:\/?#@]+):(\d+)\/?(?:#.*)?$/i);
  if (m) { if (/^http$/i.test(m[1])) proto = "http"; user = dec(m[2]); pass = dec(m[3]); host = m[4]; port = m[5]; }
  else if (t.includes("://")) return null;
  else if (/@/.test(t)) {
    const at = t.lastIndexOf("@"), cred = t.slice(0, at), hp = t.slice(at + 1).split(":");
    const i = cred.indexOf(":"); user = i < 0 ? cred : cred.slice(0, i); pass = i < 0 ? "" : cred.slice(i + 1);
    [host, port] = hp;
  } else {
    const a = t.split(":");
    if (a.length < 2) return null;
    host = a[0]; port = a[1]; user = a[2] || ""; pass = a.slice(3).join(":");
  }
  host = String(host || "").toLowerCase(); port = +port;
  if (!(ip4.test(host) || hostRe.test(host)) || !(port > 0 && port < 65536)) return null;
  if (user.length > 255 || pass.length > 255) return null;
  return { proto, host, port, user, pass };
}
const idList = (v) => [...new Set((Array.isArray(v) ? v : []).map(Number).filter((x) => Number.isInteger(x) && x > 0))].slice(0, 200);
const landFor = (l, uid) => JSON.parse(l.user_ids || "[]").includes(uid);
// 用户能用哪些节点：server_ids 为空 = 全部节点（之后新加的节点也包含）；否则是节点 id 的 JSON 数组
const userServers = (u) => (u.server_ids ? JSON.parse(u.server_ids) : null);
const userOn = (u, sid) => { const l = userServers(u); return !l || l.includes(sid); };
const relayFor = (r, uid) => !!r.all_users || JSON.parse(r.user_ids || "[]").includes(uid);
// 中转入口：第三方填 "地址:端口"（域名或 IPv4）
function parseEntry(str) {
  const m = String(str || "").trim().replace(/^[a-z]+:\/\//i, "").match(/^([a-z0-9.-]{3,100}):(\d{1,5})$/i);
  if (!m || +m[2] < 1 || +m[2] > 65535) return null;
  return { host: m[1].toLowerCase(), port: +m[2] };
}
// 机场订阅（做链式代理的前置）：校验链接和筛选，试拉一次数节点。拉不到也允许保存（有的机场挡 Cloudflare 的 IP）
function airportInput(body, x = {}) {
  const url = body.sub_url != null ? String(body.sub_url).trim() : x.sub_url;
  if (!/^https?:\/\/[^\s]{4,}$/i.test(url || "") || url.length > 800) return { err: "机场订阅链接不对" };
  const filter = body.filter != null ? String(body.filter).trim().slice(0, 100) : x.filter || "";
  if (filter) {
    if (/\(\?[=!<]/.test(filter)) return { err: "筛选不支持 (?= (?! (?< 写法" };
    try { new RegExp(filter, "i"); } catch { return { err: "筛选写法不对，例如：香港|HK" }; }
  }
  return { url, filter };
}
async function probeAirport(url, filter) {
  const at = now();
  try {
    const r = await fetch(url, { headers: { "user-agent": "clash.meta" }, signal: AbortSignal.timeout(8000) });
    if (!r.ok) return { ok: false, err: `订阅返回 ${r.status}`, at };
    let t = await r.text(), names = [];
    if (/^\s*proxies\s*:/m.test(t)) {
      names = [...t.matchAll(/^\s*-\s*\{?\s*name\s*:\s*["']?([^"',}\r\n]+)/gm)].map((m) => m[1].trim());
    } else {
      try { const d = new TextDecoder().decode(Uint8Array.from(atob(t.replace(/\s+/g, "")), (c) => c.charCodeAt(0))); if (d.includes("://")) t = d; } catch {}
      names = t.split(/\r?\n/).map((l) => l.trim()).filter((l) => /^[a-z0-9]+:\/\//i.test(l))
        .map((l) => { const i = l.indexOf("#"); try { return i < 0 ? "" : decodeURIComponent(l.slice(i + 1)); } catch { return l.slice(i + 1); } });
    }
    if (!names.length) return { ok: false, err: "没认出节点，检查链接是否正确", at };
    const re = filter ? new RegExp(filter, "i") : null;
    const matched = re ? names.filter((n) => re.test(n)).length : names.length;
    return { ok: matched > 0, total: names.length, matched, err: matched ? "" : "筛选后没有节点", at };
  } catch (e) {
    return { ok: false, err: e?.name === "TimeoutError" ? "拉取订阅超时" : "拉取订阅失败", at };
  }
}
// 机场前置要用落地的 Shadowsocks 入站：没开就打开
async function ensureSs(env, s) {
  const ss = await env.DB.prepare("SELECT * FROM routes WHERE server_id=? AND kind='ss'").bind(s.id).first();
  if (!ss) return false;
  if (!ss.enabled) {
    await env.DB.batch([env.DB.prepare("UPDATE routes SET enabled=1 WHERE id=?").bind(ss.id),
      env.DB.prepare("UPDATE servers SET version=version+1 WHERE id=?").bind(s.id)]);
    await event(env, s.id, "打开了链式落地（Shadowsocks），供机场前置使用");
  }
  return true;
}

// 落地的直连端口或 IP 变了：让做中转的节点重新生成转发配置
async function bumpVias(env, landingId) {
  await env.DB.prepare("UPDATE servers SET version=version+1 WHERE id IN (SELECT via_id FROM relays WHERE server_id=? AND via_id IS NOT NULL)").bind(landingId).run();
}
async function hasThirdParty(env, landingId) {
  return !!(await env.DB.prepare("SELECT id FROM relays WHERE server_id=? AND via_id IS NULL AND sub_url='' AND enabled=1 LIMIT 1").bind(landingId).first());
}
// 每个用户、每个落地派生一个独立 UUID：节点连的是同一个入站，xray 按这个 UUID 决定从哪个落地出去
async function landUuid(u, l) {
  const x = await sha256(`${u.uuid}|land|${l.id}|${l.salt}`);
  return `${x.slice(0, 8)}-${x.slice(8, 12)}-4${x.slice(13, 16)}-${(8 | (parseInt(x[16], 16) & 3)).toString(16)}${x.slice(17, 20)}-${x.slice(20, 32)}`;
}

async function setting(env, k) {
  const r = await env.DB.prepare("SELECT v FROM settings WHERE k=?").bind(k).first();
  return r ? r.v : null;
}
async function event(env, serverId, msg, alert = false) {
  await env.DB.prepare("INSERT INTO events (server_id, at, msg) VALUES (?,?,?)").bind(serverId, now(), msg).run();
  if (alert) await notify(env, serverId, msg).catch(() => {});
}

// Telegram 告警：面板“设置”里填了机器人令牌和 chat id 才会发
const tgApi = (env) => env.TG_API || "https://api.telegram.org";   // TG_API 只在自动测试里用
async function notify(env, serverId, msg) {
  const token = await setting(env, "tg_token"), chat = await setting(env, "tg_chat");
  if (!token || !chat) return { ok: false, error: "还没设置 Telegram" };
  let name = "";
  if (serverId) {
    const s = await env.DB.prepare("SELECT name FROM servers WHERE id=?").bind(serverId).first();
    if (s) name = `【${s.name}】`;
  }
  const r = await fetch(`${tgApi(env)}/bot${token}/sendMessage`, {
    method: "POST", headers: { "content-type": "application/json" },
    body: JSON.stringify({ chat_id: chat, text: `NodePilot ${name}${msg}`, disable_web_page_preview: true }),
  });
  const d = await r.json().catch(() => ({}));
  return d.ok ? { ok: true } : { ok: false, error: d.description || `HTTP ${r.status}` };
}
// 用面板里保存的 Cloudflare 令牌（只需 DNS 编辑权限），把橙色云域名的 A 记录改成新 IP
async function updateDns(env, host, ip) {
  const token = await setting(env, "cf_token");
  if (!token) return { ok: false, error: "没有设置 Cloudflare 令牌" };
  const H = { authorization: `Bearer ${token}`, "content-type": "application/json" };
  const api = (path, init = {}) => fetch("https://api.cloudflare.com/client/v4" + path, { ...init, headers: H }).then((r) => r.json());
  const parts = host.split(".");
  let zone = null;
  for (let i = 0; i < parts.length - 1 && !zone; i++) {
    const z = await api(`/zones?name=${parts.slice(i).join(".")}`);
    if (z.result?.length) zone = z.result[0].id;
  }
  if (!zone) return { ok: false, error: `令牌没有 ${host} 所在域名的权限` };
  const recs = await api(`/zones/${zone}/dns_records?type=A&name=${host}`);
  const r = recs.result?.[0]
    ? await api(`/zones/${zone}/dns_records/${recs.result[0].id}`, { method: "PATCH", body: JSON.stringify({ content: ip }) })
    : await api(`/zones/${zone}/dns_records`, { method: "POST", body: JSON.stringify({ type: "A", name: host, content: ip, proxied: true, ttl: 1 }) });
  return r.success ? { ok: true } : { ok: false, error: r.errors?.[0]?.message || "Cloudflare 接口出错" };
}

// agent 上报的公网 IP 变了（通常是你在服务商后台换了 IP）
async function onIpChange(env, s, oldIp, newIp) {
  const acts = new Set(JSON.parse(s.actions || "[]")); acts.add("check");
  await env.DB.prepare("UPDATE servers SET status='ok', ok_streak=0, version=version+1, actions=?, alerts=json_remove(alerts,'$.unstable') WHERE id=?").bind(JSON.stringify([...acts]), s.id).run();
  let dns = "";
  if (s.cf_host) {
    const r = await updateDns(env, s.cf_host, newIp);
    dns = r.ok ? `，Cloudflare 解析 ${s.cf_host} 已自动改成新 IP` : `。请到 Cloudflare 把 ${s.cf_host} 的 A 记录改成 ${newIp}（${r.error}）`;
  }
  await bumpVias(env, s.id);
  // 这台做中转的：落地那边的检测地址也要更新
  await env.DB.prepare("UPDATE servers SET version=version+1 WHERE id IN (SELECT server_id FROM relays WHERE via_id=?)").bind(s.id).run();
  const tp = (await hasThirdParty(env, s.id)) ? `。第三方中转的转发目标需要改成 ${newIp}` : "";
  await event(env, s.id, `IP 已变更：${oldIp} → ${newIp}，订阅已更新、直连已恢复，正在重新检测${dns}${tp}`, true);
}

async function setSetting(env, k, v) {
  if (v == null) return env.DB.prepare("DELETE FROM settings WHERE k=?").bind(k).run();
  return env.DB.prepare("INSERT INTO settings (k,v) VALUES (?,?) ON CONFLICT(k) DO UPDATE SET v=excluded.v").bind(k, String(v)).run();
}
const today = () => new Date(now() + 8 * 3600 * 1000).toISOString().slice(0, 10);  // 北京时间的日期

// 流量按月重置：算出最近一个该重置的日子（当月没有这一天就用月底），上次重置早于它就清零。面板停了几天也会补上
function resetDue(day, t = today()) {
  const [y, m, d] = t.split("-").map(Number);
  const at = (yy, mm) => new Date(Date.UTC(yy, mm - 1, Math.min(day, new Date(Date.UTC(yy, mm, 0)).getUTCDate()))).toISOString().slice(0, 10);
  const cur = at(y, m);
  return t >= cur ? cur : m === 1 ? at(y - 1, 12) : at(y, m - 1);
}
async function resetTraffic(env) {
  const users = (await env.DB.prepare("SELECT id, name, up, down, reset_day, reset_at FROM users WHERE reset_day>0").all()).results;
  for (const u of users) {
    if (u.reset_at >= resetDue(u.reset_day)) continue;
    await env.DB.prepare("UPDATE users SET up=0, down=0, reset_at=? WHERE id=?").bind(today(), u.id).run();
    await event(env, null, `用户「${u.name}」流量已按月重置，上个周期用了 ${((u.up + u.down) / 1024 ** 3).toFixed(1)} GB`);
  }
}

// 流量用到 80%、3 天内到期：各提醒一次。加了额度、重置了流量或改了到期日后重新算
async function warnUsers(env) {
  for (const u of (await env.DB.prepare("SELECT id, name, up, down, quota, expire_at, warned FROM users WHERE enabled=1 AND blocked='' AND (quota>0 OR expire_at>0)").all()).results) {
    const w = JSON.parse(u.warned || "{}"), pct = u.quota ? Math.floor((u.up + u.down) / u.quota * 100) : 0, left = u.expire_at ? Math.ceil((u.expire_at - now()) / 864e5) : 99;
    const q = pct >= 80 ? 1 : 0, e = left <= 3 ? u.expire_at : 0;
    if ((w.q || 0) === q && (w.e || 0) === e) continue;
    await env.DB.prepare("UPDATE users SET warned=json_set(warned,'$.q',?,'$.e',?) WHERE id=?").bind(q, e, u.id).run();
    if (q && !w.q) await event(env, null, `用户「${u.name}」流量已用 ${pct}%，剩 ${((u.quota - u.up - u.down) / 1024 ** 3).toFixed(1)} GB`, true);
    if (e && w.e !== e) await event(env, null, `用户「${u.name}」${left} 天后到期（${bjDay(u.expire_at)}）`, true);
  }
}

// 根据到期时间和流量限额，更新每个用户的暂停状态；有变化就让所有服务器重新拉配置
async function refreshBlocked(env) {
  const users = (await env.DB.prepare("SELECT id, name, up, down, quota, expire_at, blocked FROM users").all()).results;
  let changed = false;
  for (const u of users) {
    const want = u.expire_at && u.expire_at < now() ? "expired" : u.quota && u.up + u.down >= u.quota ? "quota" : "";
    if (want === u.blocked) continue;
    changed = true;
    await env.DB.prepare("UPDATE users SET blocked=? WHERE id=?").bind(want, u.id).run();
    await event(env, null, want === "quota" ? `用户「${u.name}」流量用完，已暂停` : want === "expired" ? `用户「${u.name}」已到期，已暂停` : `用户「${u.name}」已恢复`, true);
  }
  if (changed) await bumpAll(env);
}

/* ---------------- 表结构 ---------------- */
// 新装：按 schema.sql 建全部表。老库升级：补上后来加的列。版本号存在 settings.schema，一致就跳过
const SCHEMA_V = "19";
const ADD_COLS = [
  ["users", "up INTEGER NOT NULL DEFAULT 0"], ["users", "down INTEGER NOT NULL DEFAULT 0"],
  ["users", "quota INTEGER NOT NULL DEFAULT 0"], ["users", "expire_at INTEGER NOT NULL DEFAULT 0"],
  ["users", "blocked TEXT NOT NULL DEFAULT ''"],
  ["servers", "up INTEGER NOT NULL DEFAULT 0"], ["servers", "down INTEGER NOT NULL DEFAULT 0"],
  ["servers", "alerts TEXT NOT NULL DEFAULT '{}'"], ["servers", "target_info TEXT NOT NULL DEFAULT '{}'"],
  ["servers", "target_extra TEXT NOT NULL DEFAULT ''"],
  ["landings", "user_ids TEXT NOT NULL DEFAULT '[]'"], ["landings", "proto TEXT NOT NULL DEFAULT 'socks'"],
  ["servers", "upgrade_at INTEGER NOT NULL DEFAULT 0"],
  ["relays", "sub_url TEXT NOT NULL DEFAULT ''"], ["relays", "filter TEXT NOT NULL DEFAULT ''"],
  ["servers", "gp_info TEXT NOT NULL DEFAULT '{}'"],
  ["servers", "xray_stopped INTEGER NOT NULL DEFAULT 0"],
  ["servers", "metrics TEXT NOT NULL DEFAULT '{}'"],
  ["users", "server_ids TEXT NOT NULL DEFAULT ''"],
  ["servers", "cdn_info TEXT NOT NULL DEFAULT '{}'"],
  ["users", "sub_info TEXT NOT NULL DEFAULT '{}'"],
  ["servers", "online TEXT NOT NULL DEFAULT '{}'"],
  ["users", "last_at INTEGER NOT NULL DEFAULT 0"],
  ["users", "reset_day INTEGER NOT NULL DEFAULT 0"], ["users", "reset_at TEXT NOT NULL DEFAULT ''"],
  ["users", "ip_limit INTEGER NOT NULL DEFAULT 0"], ["users", "warned TEXT NOT NULL DEFAULT '{}'"],
];
let schemaOk = false;
async function ensureSchema(env) {
  if (schemaOk) return;
  const cur = await env.DB.prepare("SELECT v FROM settings WHERE k='schema'").first().catch(() => null);
  if (cur?.v === SCHEMA_V) { schemaOk = true; return; }
  const stmts = SCHEMA.replace(/--[^\n]*/g, "").split(";").map((x) => x.trim()).filter(Boolean);
  await env.DB.batch(stmts.map((x) => env.DB.prepare(x)));
  const cols = {};
  for (const [t, def] of ADD_COLS) {
    cols[t] ||= new Set((await env.DB.prepare(`PRAGMA table_info(${t})`).all()).results.map((c) => c.name));
    if (!cols[t].has(def.split(" ")[0])) await env.DB.prepare(`ALTER TABLE ${t} ADD COLUMN ${def}`).run();
  }
  await setSetting(env, "schema", SCHEMA_V);
  schemaOk = true;
}

/* ---------------- 登录 ---------------- */
// 登录 cookie：过期时间.会话版本.签名。改密码 / “退出其他设备” 时会话版本 +1，旧 cookie 全部失效
async function sessionKey(env) {
  if (env.SESSION_SECRET) return env.SESSION_SECRET;
  await env.DB.prepare("INSERT INTO settings (k,v) VALUES ('session_secret',?) ON CONFLICT(k) DO NOTHING").bind(rand(32)).run();
  return setting(env, "session_secret");
}
async function sessionVer(env) { return (await setting(env, "session_ver")) || "1"; }
async function makeCookie(env) {
  const exp = now() + SESSION_TTL, ver = await sessionVer(env);
  const v = `${exp}.${ver}.${await hmac(await sessionKey(env), `s:${exp}:${ver}`)}`;
  return `np_s=${v}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${SESSION_TTL / 1000}`;
}
async function bumpSessions(env) {
  await setSetting(env, "session_ver", String(+(await sessionVer(env)) + 1));
  return makeCookie(env);   // 给当前这台设备发新 cookie，其他设备下次请求就要重新登录
}
async function sessionOk(req, env) {
  const c = (req.headers.get("cookie") || "").match(/(?:^|;\s*)np_s=([^;]+)/);
  if (!c) return false;
  const [exp, ver, sig] = c[1].split(".");
  if (!exp || !ver || !sig || +exp < now() || ver !== (await sessionVer(env))) return false;
  return safeEq(await hmac(await sessionKey(env), `s:${exp}:${ver}`), sig);
}

/* ---- 两步验证（TOTP，兼容 Google Authenticator / 1Password / Authy 等） ---- */
const B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
function b32encode(bytes) {
  let bits = 0, val = 0, out = "";
  for (const b of bytes) { val = (val << 8) | b; bits += 8; while (bits >= 5) { out += B32[(val >>> (bits - 5)) & 31]; bits -= 5; } }
  if (bits > 0) out += B32[(val << (5 - bits)) & 31];
  return out;
}
function b32decode(s) {
  const out = []; let bits = 0, val = 0;
  for (const ch of s.replace(/=+$/, "").toUpperCase()) {
    const i = B32.indexOf(ch); if (i < 0) continue;
    val = (val << 5) | i; bits += 5;
    if (bits >= 8) { out.push((val >>> (bits - 8)) & 255); bits -= 8; }
  }
  return new Uint8Array(out);
}
async function totpAt(secret, counter) {
  const key = await crypto.subtle.importKey("raw", b32decode(secret), { name: "HMAC", hash: "SHA-1" }, false, ["sign"]);
  const msg = new Uint8Array(8); let c = counter;
  for (let i = 7; i >= 0; i--) { msg[i] = c & 255; c = Math.floor(c / 256); }
  const h = new Uint8Array(await crypto.subtle.sign("HMAC", key, msg));
  const o = h[19] & 15;
  const n = ((h[o] & 127) << 24) | (h[o + 1] << 16) | (h[o + 2] << 8) | h[o + 3];
  return String(n % 1e6).padStart(6, "0");
}
// 允许前后各 30 秒误差；同一个验证码只能用一次
async function totpCheck(env, secret, code) {
  code = String(code || "").replace(/\s/g, "");
  if (!/^\d{6}$/.test(code)) return false;
  const cur = Math.floor(now() / 30000), last = +((await setting(env, "totp_last")) || 0);
  for (const d of [0, -1, 1]) {
    if (cur + d > last && safeEq(await totpAt(secret, cur + d), code)) { await setSetting(env, "totp_last", cur + d); return true; }
  }
  return false;
}

async function login(req, env) {
  const ip = req.headers.get("cf-connecting-ip") || "?";
  const where = `${ip}（${req.cf?.country || "?"}${req.cf?.city ? " " + req.cf.city : ""}）`;
  const since = now() - 15 * 60 * 1000;
  const fails = await env.DB.prepare("SELECT COUNT(*) n FROM login_fails WHERE ip=? AND at>?").bind(ip, since).first();
  if (fails.n >= 10) return bad("尝试次数太多，15 分钟后再试", 429);
  const fail = async (msg, extra = {}) => {
    await env.DB.prepare("INSERT INTO login_fails (ip, at) VALUES (?,?)").bind(ip, now()).run();
    await env.DB.prepare("DELETE FROM login_fails WHERE at<?").bind(since).run();
    if (fails.n + 1 === 10) await event(env, null, `面板登录连续失败 10 次，已暂时封禁：${where}`, true);
    return json({ error: msg, ...extra }, 401);
  };
  const { password, code } = await req.json().catch(() => ({}));
  const stored = await pwHash(env);
  if (!password || !(await checkPw(String(password), stored))) return fail("密码不对");
  const secret = await setting(env, "totp_secret");
  if (secret) {
    if (!code) return json({ error: "请输入两步验证码", need_code: true }, 401);
    if (!(await totpCheck(env, secret, code))) return fail("验证码不对或已用过，等下一个验证码再试", { need_code: true });
  }
  await event(env, null, `面板登录：${where}`, true);
  return json({ ok: true }, 200, { "set-cookie": await makeCookie(env) });
}

// 首次设置：还没有任何管理员密码时，第一个打开面板的人设密码
async function pwHash(env) { return (await setting(env, "pw")) || env.ADMIN_PASSWORD_HASH || null; }
async function setup(req, env) {
  if (req.method === "GET") return json({ need: !(await pwHash(env)) });
  if (await pwHash(env)) return bad("已经设置过密码", 403);
  const { password } = await req.json().catch(() => ({}));
  if (String(password || "").length < 10) return bad("密码至少 10 位");
  const r = await env.DB.prepare("INSERT INTO settings (k,v) VALUES ('pw',?) ON CONFLICT(k) DO NOTHING").bind(await makePwHash(String(password))).run();
  if (!r.meta.changes) return bad("已经设置过密码", 403);
  const ip = req.headers.get("cf-connecting-ip") || "?";
  await event(env, null, `面板初始化：设置了管理员密码（${ip}）`);
  return json({ ok: true }, 200, { "set-cookie": await makeCookie(env) });
}

/* ---------------- 面板 API ---------------- */
// 给其他面板读的节点状态：只有编号、名称、在线、资源占用和近 15 分钟曲线，不含 IP、用户、线路和订阅
async function publicStatus(req, env) {
  const key = (req.headers.get("authorization") || "").replace(/^Bearer /, "");
  const want = await setting(env, "status_key");
  if (!want || !key || (await sha256(key)) !== want) return bad("unauthorized", 401);
  const rows = (await env.DB.prepare("SELECT id, name, last_seen, metrics FROM servers WHERE status!='new' ORDER BY id").all()).results;
  return json({ nodes: rows.map((s) => {
    const m = JSON.parse(s.metrics || "{}"), h = (m.hist || []).at(-1) || [], n = (x) => (Number.isFinite(x) ? x : 0);
    // 样本格式和 agent 上报一致：[时间, CPU, 内存, 交换, 硬盘, 下载, 上传, TCP, UDP]
    const g = m.static || {}, info = { cores: n(g.cores), model: String(g.model || "").slice(0, 60), load: (Array.isArray(g.load) ? g.load : []).map(n) };
    for (const k of ["mem_used", "mem_total", "disk_used", "disk_total", "swap_used", "swap_total", "tcp", "udp"]) info[k] = n(g[k]);
    return { id: s.id, info, hist: (m.hist || []).filter(Array.isArray).map((x) => [n(x[0]), n(x[1]), n(x[2]), n(x[5]), n(x[6]), n(x[3]), n(x[4]), n(x[7]), n(x[8])]),
      name: s.name, online: !!s.last_seen && now() - s.last_seen < 150000, last_seen: s.last_seen || 0,
      cpu: n(h[1]), mem: n(h[2]), disk: n(h[4]), rx: n(h[5]), tx: n(h[6]), uptime: n(m.static?.uptime) };
  }) });
}

// 历史数据（封锁检测、活动、往日流量）平时不变，缓存在内存里，变了才重读，省 D1 读取额度。
// checks / events 看自增序号有没有变；在面板里做任何修改都清空；其他实例改的最多晚 10 分钟看到
let CACHE = {};
async function cached(k, ver, ttl, load) {
  const c = CACHE[k];
  if (c && c.ver === ver && now() - c.at < ttl) return c.v;
  const v = await load();
  CACHE[k] = { ver, at: now(), v };
  return v;
}

async function state(env) {
  const q = (sql, ...a) => env.DB.prepare(sql).bind(...a);
  const [servers, routes, users, day, lands, rels, sets, seqs, bk] = (await env.DB.batch([
    q("SELECT * FROM servers ORDER BY id"),
    q("SELECT * FROM routes ORDER BY id"),
    q("SELECT id,name,uuid,sub_token,enabled,created_at,up,down,quota,expire_at,blocked,server_ids,sub_info,last_at,reset_day,ip_limit FROM users ORDER BY id"),
    q("SELECT server_id, user_id, up, down FROM traffic_daily WHERE day=?", today()),
    q("SELECT id,server_id,name,proto,host,port,user,pass,enabled,info,user_ids,salt FROM landings ORDER BY id"),
    q("SELECT * FROM relays ORDER BY id"),
    q("SELECT k, v FROM settings WHERE k NOT LIKE 'diag:%'"),
    q("SELECT name, seq FROM sqlite_sequence WHERE name IN ('checks','events')"),
    q("SELECT at FROM backups WHERE kind='auto' ORDER BY at DESC LIMIT 1"),
  ])).map((x) => x.results);
  const set = Object.fromEntries(sets.map((x) => [x.k, x.v])), seq = Object.fromEntries(seqs.map((x) => [x.name, x.seq]));
  const ids = servers.map((s) => s.id).join();
  const ips = await cached("ips", ids, 60e3, async () => (await q("SELECT * FROM cf_ips ORDER BY rank").all()).results);
  const events = await cached("events", seq.events || 0, 600e3, async () => (await q("SELECT * FROM events ORDER BY id DESC LIMIT 40").all()).results);
  const checks = await cached("checks", `${seq.checks || 0}|${ids}`, 600e3, async () => !servers.length ? [] :
    (await env.DB.batch(servers.map((s) => q("SELECT at,verdict,detail FROM checks WHERE server_id=? ORDER BY at DESC LIMIT 24", s.id)))).map((x) => x.results));
  for (const u of users) {
    u.sub = subStatus(u, subKeys(u, servers, routes, lands, rels)); delete u.sub_info;
    u.servers = userServers(u); delete u.server_ids;
    u.today = day.filter((d) => d.user_id === u.id).reduce((a, d) => a + d.up + d.down, 0);
  }
  for (const l of lands) delete l.salt;
  // 在线：最近 150 秒内有流量（agent 每分钟读一次、每分钟报一次，留一点余量）
  for (const s of servers) { s.active = JSON.parse(s.online || "{}"); delete s.online; }
  for (const u of users) {
    const on = servers.map((s) => ({ name: s.name, t: 0, ...s.active[u.id] })), live = on.filter((x) => now() - x.t < 150e3);
    u.online = live.map((x) => x.name);
    u.ips = Math.max(0, ...live.map((x) => x.n || 0));   // 同一台设备可能同时连几个节点，取最多的那个节点，不相加
    u.last_at = Math.max(u.last_at, ...on.map((x) => x.t));
  }
  for (const s of servers) delete s.active;
  for (const [i, s] of servers.entries()) {
    delete s.token_hash;
    s.landings = lands.filter((l) => l.server_id === s.id).map((l) => ({ ...l, info: JSON.parse(l.info || "{}"), user_ids: JSON.parse(l.user_ids || "[]") }));
    s.routes = routes.filter((r) => r.server_id === s.id).map((r) => ({ ...r, params: JSON.parse(r.params) }));
    s.relays = rels.filter((x) => x.server_id === s.id).map((x) => {
      const v = x.via_id ? servers.find((y) => y.id === x.via_id) : null;
      return { ...x, info: JSON.parse(x.info || "{}"), user_ids: JSON.parse(x.user_ids || "[]"), entry_host: v ? v.public_ip || "" : x.host, via_name: v ? v.name : "" };
    });
    s.relay_for = rels.filter((x) => x.via_id === s.id).map((x) => ({ id: x.id, name: x.name, port: x.port, to: servers.find((y) => y.id === x.server_id)?.name || "" }));
    s.cf_ips = ips.filter((x) => x.server_id === s.id);
    s.checks = checks[i].map((c) => ({ ...c, detail: JSON.parse(c.detail) }));
    s.actions = JSON.parse(s.actions);
    s.alerts = JSON.parse(s.alerts || "{}");
    s.target_info = JSON.parse(s.target_info || "{}");
    s.gp_info = JSON.parse(s.gp_info || "{}");
    s.cdn_info = JSON.parse(s.cdn_info || "{}");
    s.metrics = JSON.parse(s.metrics || "{}");
    s.today = day.filter((d) => d.server_id === s.id).reduce((a, d) => a + d.up + d.down, 0);
  }
  const tg = { configured: !!set.tg_token, chat: set.tg_chat || "" };
  const cfToken = !!set.cf_token, gpToken = !!set.gp_token, twofa = !!set.totp_secret, statusKey = !!set.status_key;
  const backup = { on: !!set.bk_key, sent: +set.bk_sent || 0, err: set.bk_err || "", last: bk[0]?.at || 0 };
  const upd = JSON.parse(set.upd_latest || "{}");
  const ver = { panel: PANEL_VERSION, agent: AGENT_LATEST, selfUpgrade: AGENT_SELF_UPGRADE, agentAuto: set.agent_auto !== "0",
    upstream: UPSTREAM.includes("__") ? "" : UPSTREAM, latest: upd.v || "", checkedAt: upd.at || 0,
    ghRepo: set.gh_repo || "", ghToken: !!set.gh_token,
    pending: upd.hist || [], changelog: CHANGELOG.slice(0, 6), xray: XRAY_GOOD,
    xrayList: JSON.parse(set.xray_releases || "{}").list || [], xraySwitchMin: XRAY_SWITCH_MIN };
  // 最近 30 天的流量明细（北京时间）：总趋势、每个节点每天、每个用户近 7 天、本月
  const dayAgo = (n) => new Date(now() + 8 * 3600e3 - n * 864e5).toISOString().slice(0, 10);
  const since = dayAgo(29), week = dayAgo(6), month = today().slice(0, 8) + "01";
  const past = await cached("traffic", today(), 600e3, async () => (await q("SELECT day, server_id, user_id, up+down AS b FROM traffic_daily WHERE day>=? AND day<?", since, today()).all()).results);
  const rows = [...past, ...day.map((d) => ({ day: today(), server_id: d.server_id, user_id: d.user_id, b: d.up + d.down }))];
  const byDay = {};
  for (const r of rows) byDay[r.day] = (byDay[r.day] || 0) + r.b;
  const trend = Object.keys(byDay).sort().map((day) => ({ day, bytes: byDay[day] }));
  for (const s of servers) {
    const mine = rows.filter((r) => r.server_id === s.id), d = {};
    for (const r of mine) d[r.day] = (d[r.day] || 0) + r.b;
    s.days = d;
    s.month = mine.filter((r) => r.day >= month).reduce((a, r) => a + r.b, 0);
    s.month_users = new Set(mine.filter((r) => r.day >= month && r.user_id > 0 && r.b > 0).map((r) => r.user_id)).size;
  }
  for (const u of users) {
    const mine = rows.filter((r) => r.user_id === u.id && r.b > 0);
    u.week = mine.filter((r) => r.day >= week).reduce((a, r) => a + r.b, 0);
    if (!u.last_at) u.last_day = mine.reduce((a, r) => (r.day > a ? r.day : a), "");   // 升级前没有精确时间，用流量明细里的日期
  }
  return { servers, users, events, tg, cfToken, gpToken, statusKey, twofa, ver, trend, now: now(), backup };
}

/* ---------------- 面板更新（经 GitHub） ----------------
   一键部署时 Cloudflare 在用户的 GitHub 里建了一个仓库并连上自动部署。更新 = 把公开仓库最新的文件
   提交到用户的仓库（保留用户自己的 wrangler.toml），Cloudflare 收到推送后自动重新部署。 */
const GH = "https://api.github.com";
async function gh(token, path, init = {}) {
  const r = await fetch(GH + path, { ...init, headers: { authorization: `Bearer ${token}`, accept: "application/vnd.github+json",
    "user-agent": "NodePilot", "x-github-api-version": "2022-11-28", ...(init.body ? { "content-type": "application/json" } : {}) } });
  const d = await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(r.status === 401 ? "GitHub 令牌无效或已过期" : r.status === 403 || r.status === 404 ? "令牌没有这个仓库的权限，或仓库不存在" : `GitHub 返回 ${r.status}：${d.message || ""}`);
  return d;
}
// 上游最新版本和更新日志（version.json：{ version, date, notes, history: [{v, date, notes}] }），缓存 1 小时
async function latestVersion(env, force) {
  if (!UPSTREAM || UPSTREAM.includes("__")) return null;
  const c = JSON.parse((await setting(env, "upd_latest")) || "{}");
  if (!force && c.v && now() - c.at < 3600e3) return c.v;
  const r = await fetch(`https://raw.githubusercontent.com/${UPSTREAM}/main/version.json`, { signal: AbortSignal.timeout(6000) }).catch(() => null);
  const j = r && r.ok ? await r.json().catch(() => ({})) : {};
  const v = typeof j.version === "string" ? j.version : null;
  if (v) {
    const hist = (Array.isArray(j.history) ? j.history : [{ v, date: j.date, notes: j.notes }])
      .filter((x) => x && typeof x.v === "string" && verLt(PANEL_VERSION, x.v)).slice(0, 10)
      .map((x) => ({ v: x.v, date: String(x.date || ""), notes: (Array.isArray(x.notes) ? x.notes : []).slice(0, 10).map(String) }));
    await setSetting(env, "upd_latest", JSON.stringify({ v, at: now(), hist }));
  }
  return v || c.v || null;
}
// Xray 最近的发布版本（版本切换用）：读官方 releases.atom（不占 GitHub API 额度），缓存 1 天
async function xrayReleases(env, force) {
  const c = JSON.parse((await setting(env, "xray_releases")) || "{}");
  if (!force && c.list?.length && now() - c.at < 864e5) return c.list;
  const r = await fetch("https://github.com/XTLS/Xray-core/releases.atom", { headers: { "user-agent": "NodePilot" }, signal: AbortSignal.timeout(8000) }).catch(() => null);
  const xml = r && r.ok ? await r.text().catch(() => "") : "";
  const list = [...xml.matchAll(/<entry>[\s\S]*?<updated>([^<]+)<\/updated>[\s\S]*?\/releases\/tag\/v?([\d.]+)"/g)].map((m) => ({ v: m[2], date: m[1].slice(0, 10) })).slice(0, 15);
  if (list.length) await setSetting(env, "xray_releases", JSON.stringify({ list, at: now() }));
  return list.length ? list : c.list || [];
}
const XRAY_SWITCH_MIN = "0.19.0";   // 能切换指定版本、重启内核的最低 agent 版本
const KEEP = new Set(["wrangler.toml", "wrangler.json", "wrangler.jsonc"]);   // 用户仓库里的部署配置不覆盖
async function runUpdate(env) {
  const token = await setting(env, "gh_token"), repo = await setting(env, "gh_repo");
  if (!token || !repo) throw new Error("先填 GitHub 令牌和仓库");
  const up = await gh(token, `/repos/${UPSTREAM}/commits/main`);
  const tree = await gh(token, `/repos/${UPSTREAM}/git/trees/${up.commit.tree.sha}?recursive=1`);
  const files = tree.tree.filter((x) => x.type === "blob" && !KEEP.has(x.path) && x.size < 5e6);
  if (files.length > 40) throw new Error("文件太多，请手动更新");
  const info = await gh(token, `/repos/${repo}`);
  const ref = await gh(token, `/repos/${repo}/git/ref/heads/${info.default_branch}`);
  const head = await gh(token, `/repos/${repo}/git/commits/${ref.object.sha}`);
  const entries = [];
  for (const f of files) {
    const b = await gh(token, `/repos/${UPSTREAM}/git/blobs/${f.sha}`);
    const nb = await gh(token, `/repos/${repo}/git/blobs`, { method: "POST", body: JSON.stringify({ content: b.content.replace(/\n/g, ""), encoding: "base64" }) });
    entries.push({ path: f.path, mode: f.mode, type: "blob", sha: nb.sha });
  }
  const nt = await gh(token, `/repos/${repo}/git/trees`, { method: "POST", body: JSON.stringify({ base_tree: head.tree.sha, tree: entries }) });
  if (nt.sha === head.tree.sha) return { changed: false };
  const v = (await latestVersion(env, true)) || up.sha.slice(0, 7);
  const c = await gh(token, `/repos/${repo}/git/commits`, { method: "POST", body: JSON.stringify({ message: `更新到 NodePilot ${v}`, tree: nt.sha, parents: [head.sha] }) });
  await gh(token, `/repos/${repo}/git/refs/heads/${info.default_branch}`, { method: "PATCH", body: JSON.stringify({ sha: c.sha }) });
  return { changed: true, version: v, files: entries.length };
}

/* ---------------- 备份：导出 / 导入 ----------------
   导出节点、线路、用户、加速线路、出口代理、CF 优选 IP 和设置；不含事件日志、检测记录、每日流量明细。
   登录密码、会话密钥、两步验证不导出也不导入：导入后仍用当前面板的密码登录。 */
const BACKUP_TABLES = ["settings", "servers", "routes", "users", "landings", "relays", "cf_ips"];
const BACKUP_SKIP = new Set(["pw", "status_key", "session_secret", "session_ver", "totp_secret", "totp_pending", "totp_last", "schema", "upd_latest", "upd_notified", "xray_latest", "xray_releases",
  "bk_key", "bk_sent", "bk_try", "bk_err"]);
async function exportBackup(env) {
  const tables = {};
  for (const t of BACKUP_TABLES) {
    let rows = (await env.DB.prepare(`SELECT * FROM ${t}`).all()).results;
    if (t === "settings") rows = rows.filter((r) => !BACKUP_SKIP.has(r.k) && !r.k.startsWith("diag:"));
    if (t === "servers") rows = rows.map(({ metrics, online, ...r }) => r);   // 近 15 分钟的资源曲线、在线状态没必要备份
    tables[t] = rows;
  }
  return { app: "nodepilot", version: PANEL_VERSION, schema: SCHEMA_V, at: now(), tables };
}
async function importBackup(env, b) {
  if (!b || b.app !== "nodepilot" || typeof b.tables !== "object") throw new Error("不是 NodePilot 的备份文件");
  if (!Array.isArray(b.tables.servers) || !Array.isArray(b.tables.users)) throw new Error("备份文件不完整");
  const st = [];
  const counts = {};
  for (const t of BACKUP_TABLES) {
    const cols = new Set((await env.DB.prepare(`PRAGMA table_info(${t})`).all()).results.map((c) => c.name));
    let rows = Array.isArray(b.tables[t]) ? b.tables[t] : [];
    if (t === "settings") rows = rows.filter((r) => r && typeof r.k === "string" && !BACKUP_SKIP.has(r.k));
    st.push(t === "settings" ? env.DB.prepare(`DELETE FROM settings WHERE k NOT IN (${[...BACKUP_SKIP].map(() => "?").join(",")})`).bind(...BACKUP_SKIP)
      : env.DB.prepare(`DELETE FROM ${t}`));
    counts[t] = rows.length;
    if (!rows.length) continue;
    // 只导当前表结构里有的列（新旧版本备份都能导）；一条 INSERT 带多行，绑定参数不超过 100 个
    const use = Object.keys(rows[0]).filter((c) => cols.has(c) && /^[a-z_]+$/.test(c));
    const per = Math.max(1, Math.floor(100 / use.length));
    for (let i = 0; i < rows.length; i += per) {
      const part = rows.slice(i, i + per);
      st.push(env.DB.prepare(`INSERT INTO ${t} (${use.join(",")}) VALUES ${part.map(() => `(${use.map(() => "?").join(",")})`).join(",")}`)
        .bind(...part.flatMap((r) => use.map((c) => r[c] === undefined ? null : r[c]))));
    }
  }
  st.push(env.DB.prepare("DELETE FROM checks"), env.DB.prepare("DELETE FROM traffic_daily"));   // 旧面板的检测记录和流量明细对不上新数据
  // 让每台 agent 重新拉一次配置：版本号用当前时间（毫秒），保证比 agent 手里的大（只 +1 可能刚好撞上，agent 就不会更新）；
  // 备份里没执行完的指令作废；心跳时间算刚刚，免得恢复旧备份后误报离线
  st.push(env.DB.prepare("UPDATE servers SET version=?, applied_version=0, actions='[]', last_seen=CASE WHEN last_seen IS NULL THEN NULL ELSE ? END").bind(now(), now()));
  await env.DB.batch(st);   // 一个事务：要么全部导入，要么一点不改
  CACHE = {};
  return counts;
}

/* ---------------- 自动备份 ----------------
   面板里：每天一份，保留 30 天。Telegram：设了备份密码才发，每周一份加密文件，用来防 Cloudflare 账号或数据库丢失。
   不存备份密码本身，只存由它派生的密钥（bk_key = {salt, key}）；加密文件里带 salt，恢复时输入密码即可解开 */
const BACKUP_KEEP = 30 * 864e5, BACKUP_ITER = 100000;   // 100000 是 Workers 允许的上限
const toB64 = (buf) => { const u = new Uint8Array(buf); let s = ""; for (let i = 0; i < u.length; i += 8192) s += String.fromCharCode(...u.subarray(i, i + 8192)); return btoa(s); };
const fromB64 = (s) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
const pipe = (data, t) => new Response(new Blob([data]).stream().pipeThrough(t)).arrayBuffer();
const gzip = (s) => pipe(s, new CompressionStream("gzip"));
const gunzip = async (u) => new TextDecoder().decode(await pipe(u, new DecompressionStream("gzip")));

async function saveBackup(env, kind) {
  const d = await exportBackup(env);
  await env.DB.batch([
    env.DB.prepare("INSERT INTO backups (at, kind, servers, users, data) VALUES (?,?,?,?,?)")
      .bind(d.at, kind, d.tables.servers.length, d.tables.users.length, toB64(await gzip(JSON.stringify(d)))),
    env.DB.prepare("DELETE FROM backups WHERE at<?").bind(now() - BACKUP_KEEP),
    env.DB.prepare("DELETE FROM backups WHERE kind='pre' AND id NOT IN (SELECT id FROM backups WHERE kind='pre' ORDER BY id DESC LIMIT 10)"),
  ]);
}
const readBackup = async (row) => JSON.parse(await gunzip(fromB64(row.data)));

const aesKey = (raw, use) => crypto.subtle.importKey("raw", raw, "AES-GCM", false, [use]);
async function encryptBackup(d, k) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const data = await crypto.subtle.encrypt({ name: "AES-GCM", iv }, await aesKey(unhex(k.key), "encrypt"), await gzip(JSON.stringify(d)));
  return { app: "nodepilot-encrypted", v: 1, at: d.at, kdf: "PBKDF2-SHA256", iter: BACKUP_ITER, salt: k.salt, iv: toB64(iv), data: toB64(data) };
}
async function decryptBackup(f, password) {
  if (!password) throw new Error("请输入备份密码");
  if (f.v !== 1 || !/^[0-9a-f]{32}$/.test(f.salt || "") || typeof f.data !== "string" || typeof f.iv !== "string") throw new Error("加密备份文件不完整");
  const key = await aesKey(unhex(await pbkdf2(String(password), f.salt, BACKUP_ITER)), "decrypt");
  let raw;
  try { raw = await crypto.subtle.decrypt({ name: "AES-GCM", iv: fromB64(f.iv) }, key, fromB64(f.data)); } catch { throw new Error("备份密码不对，或文件已损坏"); }
  return JSON.parse(await gunzip(raw));
}

const bjDay = (t) => new Date(t + 8 * 3600e3).toISOString().slice(0, 10);
async function sendBackup(env) {
  const k = JSON.parse((await setting(env, "bk_key")) || "null"), token = await setting(env, "tg_token"), chat = await setting(env, "tg_chat");
  if (!k) return { ok: false, error: "还没设置备份密码" };
  if (!token || !chat) return { ok: false, error: "还没设置 Telegram" };
  await setSetting(env, "bk_try", now());
  let error = "";
  try {
    const f = new FormData();
    f.append("chat_id", chat);
    f.append("caption", "NodePilot 加密备份。在 设置 → 备份 导入，需要备份密码。");
    f.append("document", new Blob([JSON.stringify(await encryptBackup(await exportBackup(env), k))], { type: "application/json" }), `nodepilot-backup-${bjDay(now())}.encrypted.json`);
    const d = await fetch(`${tgApi(env)}/bot${token}/sendDocument`, { method: "POST", body: f, signal: AbortSignal.timeout(20000) }).then((r) => r.json());
    if (!d.ok) error = d.description || "Telegram 拒绝了文件";
  } catch { error = "连不上 Telegram"; }   // 不带原始错误：里面可能有机器人令牌
  const old = await setting(env, "bk_err");
  await setSetting(env, "bk_err", error || null);
  if (!error) { await setSetting(env, "bk_sent", now()); return { ok: true }; }
  if (!old) await event(env, null, `加密备份发送到 Telegram 失败：${error}`);
  return { ok: false, error };
}
// 由定时任务每 5 分钟调用
async function autoBackup(env) {
  const last = await env.DB.prepare("SELECT at FROM backups WHERE kind='auto' ORDER BY at DESC LIMIT 1").first();
  if (!last || bjDay(last.at) !== bjDay(now())) {
    const n = await env.DB.prepare("SELECT (SELECT COUNT(*) FROM servers)+(SELECT COUNT(*) FROM users) AS n").first();
    if (n.n) await saveBackup(env, "auto");          // 空面板不备份
  }
  if (!(await setting(env, "bk_key")) || !(await setting(env, "tg_token")) || !(await setting(env, "tg_chat"))) return;
  if (now() - (+(await setting(env, "bk_sent")) || 0) >= 7 * 864e5 && now() - (+(await setting(env, "bk_try")) || 0) >= 6 * 3600e3) await sendBackup(env);
}
// 恢复：先存一份当前数据，恢复错了还能退回来
async function restoreBackup(env, d, from) {
  if (!d || d.app !== "nodepilot" || !Array.isArray(d.tables?.servers) || !Array.isArray(d.tables?.users)) throw new Error("不是 NodePilot 的备份文件，或文件不完整");
  await saveBackup(env, "pre");
  const c = await importBackup(env, d);
  await event(env, null, `${from}：${c.servers} 个节点、${c.users} 个用户、${c.relays || 0} 条加速线路、${c.landings || 0} 个出口代理`, true);
  return c;
}

async function admin(req, env, url) {
  const p = url.pathname, m = req.method;
  if (m !== "GET" && req.headers.get("x-np") !== "1") return bad("bad request");
  if (m !== "GET") CACHE = {};
  const body = m === "GET" || m === "DELETE" ? {} : await req.json().catch(() => ({}));
  let r;

  if (p === "/api/state" && m === "GET") return json(await state(env));

  if (p === "/api/servers" && m === "POST") {
    const name = String(body.name || "").trim().slice(0, 40);
    if (!name) return bad("请填写名称");
    const token = rand(32);
    const res = await env.DB.prepare("INSERT INTO servers (name, token_hash, cf_host, created_at) VALUES (?,?,?,?)")
      .bind(name, await sha256(token), String(body.cf_host || "").trim().toLowerCase() || null, now()).run();
    await event(env, res.meta.last_row_id, `添加节点「${name}」`);
    return json({ id: res.meta.last_row_id, token });
  }
  if ((r = p.match(/^\/api\/servers\/(\d+)$/))) {
    const id = +r[1];
    if (m === "PATCH") {
      const s = await env.DB.prepare("SELECT * FROM servers WHERE id=?").bind(id).first();
      if (!s) return bad("没有这个节点", 404);
      const name = body.name != null ? String(body.name).trim().slice(0, 40) || s.name : s.name;
      const cf = body.cf_host != null ? String(body.cf_host).trim().toLowerCase() || null : s.cf_host;
      const custom = body.custom_ips != null
        ? [...new Set(String(body.custom_ips).match(/\d{1,3}(?:\.\d{1,3}){3}/g) || [])].filter((x) => ip4.test(x)).slice(0, 20).join(" ")
        : s.custom_ips;
      const extra = body.target_extra != null
        ? [...new Set((String(body.target_extra).toLowerCase().match(/[a-z0-9-]+(\.[a-z0-9-]+)+/g) || []))].slice(0, 20).join(" ")
        : s.target_extra;
      await env.DB.prepare("UPDATE servers SET name=?, cf_host=?, custom_ips=?, target_extra=? WHERE id=?").bind(name, cf, custom, extra, id).run();
      // 换了 CDN 域名：旧检测结果作废，下发新域名让 agent 重新检测和优选
      if (cf !== s.cf_host) await env.DB.prepare("UPDATE servers SET cdn_info='{}', version=version+1 WHERE id=?").bind(id).run();
      if (extra !== s.target_extra) await env.DB.prepare("UPDATE servers SET version=version+1, actions=? WHERE id=?")
        .bind(JSON.stringify([...new Set([...JSON.parse(s.actions), "scan_targets"])]), id).run();
      return json({ ok: true });
    }
    if (m === "DELETE") {
      await env.DB.batch([
        env.DB.prepare("DELETE FROM routes WHERE server_id=?").bind(id),
        env.DB.prepare("DELETE FROM checks WHERE server_id=?").bind(id),
        env.DB.prepare("DELETE FROM cf_ips WHERE server_id=?").bind(id),
        env.DB.prepare("DELETE FROM landings WHERE server_id=?").bind(id),
        env.DB.prepare("UPDATE servers SET version=version+1 WHERE id IN (SELECT via_id FROM relays WHERE server_id=?) OR id IN (SELECT server_id FROM relays WHERE via_id=?)").bind(id, id),
        env.DB.prepare("DELETE FROM relays WHERE server_id=? OR via_id=?").bind(id, id),
        env.DB.prepare("DELETE FROM servers WHERE id=?").bind(id),
      ]);
      // 指定了节点范围的用户：去掉这个节点
      for (const u of (await env.DB.prepare("SELECT id, server_ids FROM users WHERE server_ids!=''").all()).results) {
        const l = JSON.parse(u.server_ids).filter((x) => x !== id);
        await env.DB.prepare("UPDATE users SET server_ids=? WHERE id=?").bind(JSON.stringify(l), u.id).run();
      }
      await event(env, null, `删除节点 #${id}`);
      return json({ ok: true });
    }
  }
  if ((r = p.match(/^\/api\/servers\/(\d+)\/diag$/)) && m === "GET") return json(JSON.parse((await setting(env, `diag:${+r[1]}`)) || "{}"));
  if ((r = p.match(/^\/api\/servers\/(\d+)\/action$/)) && m === "POST") {
    const id = +r[1];
    const s = await env.DB.prepare("SELECT * FROM servers WHERE id=?").bind(id).first();
    if (!s) return bad("没有这个节点", 404);
    const a = body.action;
    if (a === "scan_targets" || a === "set_target") {
      const acts = new Set(JSON.parse(s.actions));
      if (a === "scan_targets") acts.add("scan_targets");
      else {
        const sni = String(body.sni || "").toLowerCase();
        if (!/^[a-z0-9-]+(\.[a-z0-9-]+)+$/.test(sni)) return bad("域名不对");
        acts.add("target:" + sni);
      }
      await env.DB.prepare("UPDATE servers SET actions=? WHERE id=?").bind(JSON.stringify([...acts]), id).run();
      return json({ ok: true });
    }
    if (a === "refresh_ip") {
      const acts = new Set(JSON.parse(s.actions)); acts.add("refresh_ip"); acts.add("check");
      await env.DB.prepare("UPDATE servers SET actions=? WHERE id=?").bind(JSON.stringify([...acts]), id).run();
      return json({ ok: true });
    }
    if (a === "upgrade") {
      if (!s.agent_version || verLt(s.agent_version, AGENT_SELF_UPGRADE)) return bad(`这个节点的 Agent 太旧，需要在 VPS 上运行一次升级命令`);
      if (!verLt(s.agent_version, AGENT_LATEST)) return bad("已经是最新版本");
      if (now() - (s.upgrade_at || 0) < 120e3) return bad("正在升级，约半分钟完成");
      const acts = new Set(JSON.parse(s.actions)); acts.add("upgrade");
      await env.DB.prepare("UPDATE servers SET actions=?, upgrade_at=? WHERE id=?").bind(JSON.stringify([...acts]), now(), id).run();
      await event(env, id, `Agent 升级：${s.agent_version} → ${AGENT_LATEST}`);
      return json({ ok: true });
    }
    // 切换到指定 Xray 版本（可升级也可降级），或只重启内核
    if (a === "xray_switch" || a === "restart_xray" || a === "stop_xray" || a === "start_xray") {
      const min = a === "stop_xray" || a === "start_xray" ? "0.20.0" : XRAY_SWITCH_MIN;
      if (!s.agent_version || verLt(s.agent_version, min)) return bad(`先把这个节点的 Agent 升级到 ${min} 以上`);
      const ver = String(body.version || "").replace(/^v/, "");
      if (a === "xray_switch" && !/^\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(ver)) return bad("版本号格式不对");
      const acts = new Set(JSON.parse(s.actions).filter((x) => !/^(xray:|restart_xray|stop_xray|start_xray)/.test(x)));   // 只保留最后一次内核操作
      acts.add(a === "xray_switch" ? `xray:${ver}` : a);
      await env.DB.prepare("UPDATE servers SET actions=? WHERE id=?").bind(JSON.stringify([...acts]), id).run();
      await event(env, id, { restart_xray: "重启 Xray 内核", stop_xray: "停止 Xray 内核", start_xray: "启动 Xray 内核" }[a] || `切换 Xray 内核：${s.xray_version || "未知"} → ${ver}`);
      return json({ ok: true });
    }
    if (a === "diag") {   // 让节点上传最近的日志和当前 Xray 配置
      if (!s.agent_version || verLt(s.agent_version, "0.21.0")) return bad("先把这个节点的 Agent 升级到 0.21.0 以上");
      const acts = new Set(JSON.parse(s.actions)); acts.add("diag");
      await env.DB.prepare("UPDATE servers SET actions=? WHERE id=?").bind(JSON.stringify([...acts]), id).run();
      return json({ ok: true, at: now() });
    }
    if (a === "upgrade_xray") {
      if (!s.agent_version || verLt(s.agent_version, "0.18.0")) return bad("先把这个节点的 Agent 升级到 0.18.0 以上");
      const acts = new Set(JSON.parse(s.actions)); acts.add("upgrade_xray");
      await env.DB.prepare("UPDATE servers SET actions=? WHERE id=?").bind(JSON.stringify([...acts]), id).run();
      await event(env, id, `Xray 内核升级：${s.xray_version || "未知"} → ${XRAY_GOOD}`);
      return json({ ok: true });
    }
    if (a === "check" || a === "optimize" || a === "test_lands" || a === "test_relays" || a === "test_cdn") {
      const acts = new Set(JSON.parse(s.actions)); acts.add(a);
      await env.DB.prepare("UPDATE servers SET actions=? WHERE id=?").bind(JSON.stringify([...acts]), id).run();
      return json({ ok: true });
    }
    if (a === "rotate") { await rotateReality(env, s, "手动换端口", ["reality", "hy2"], false, true); return json({ ok: true }); }
    if (a === "rotate_backup") { await rotateReality(env, s, "手动换端口", ["reality2"]); return json({ ok: true }); }
    if (a === "reset_token") {
      const token = rand(32);
      await env.DB.prepare("UPDATE servers SET token_hash=? WHERE id=?").bind(await sha256(token), id).run();
      await event(env, id, "重置了 agent 令牌，旧令牌已失效");
      return json({ token });
    }
    return bad("未知操作");
  }

  if ((r = p.match(/^\/api\/servers\/(\d+)\/landings$/)) && m === "POST") {
    const s = await env.DB.prepare("SELECT id FROM servers WHERE id=?").bind(+r[1]).first();
    if (!s) return bad("没有这个节点", 404);
    const x = parseProxy(body.link);
    if (!x) return bad(PROXY_HINT);
    const n = (await env.DB.prepare("SELECT COUNT(*) c FROM landings WHERE server_id=?").bind(s.id).first()).c;
    if (n >= 20) return bad("最多 20 个出口代理");
    const name = String(body.name || "").trim().slice(0, 30) || `出口代理${n + 1}`;
    await env.DB.batch([
      env.DB.prepare("INSERT INTO landings (server_id,name,proto,host,port,user,pass,salt,created_at,user_ids) VALUES (?,?,?,?,?,?,?,?,?,?)")
        .bind(s.id, name, x.proto, x.host, x.port, x.user, x.pass, randHex(8), now(), JSON.stringify(idList(body.user_ids))),
      env.DB.prepare("UPDATE servers SET version=version+1, actions=? WHERE id=?").bind(JSON.stringify(["test_lands"]), s.id),
    ]);
    await event(env, s.id, `添加出口代理「${name}」${x.host}:${x.port}`);
    return json({ ok: true });
  }
  if ((r = p.match(/^\/api\/landings\/(\d+)$/))) {
    const l = await env.DB.prepare("SELECT * FROM landings WHERE id=?").bind(+r[1]).first();
    if (!l) return bad("没有这个出口代理", 404);
    const bump = (acts) => env.DB.prepare("UPDATE servers SET version=version+1" + (acts ? ", actions='[\"test_lands\"]'" : "") + " WHERE id=?").bind(l.server_id);
    if (m === "DELETE") {
      await env.DB.batch([env.DB.prepare("DELETE FROM landings WHERE id=?").bind(l.id), bump()]);
      await event(env, l.server_id, `删除出口代理「${l.name}」`);
      return json({ ok: true });
    }
    if (m === "PATCH") {
      const name = body.name != null ? String(body.name).trim().slice(0, 30) || l.name : l.name;
      const on = body.enabled == null ? l.enabled : body.enabled ? 1 : 0;
      let x = { host: l.host, port: l.port, user: l.user, pass: l.pass };
      if (body.link) { x = parseProxy(body.link); if (!x) return bad(PROXY_HINT); }
      const changed = on !== l.enabled || x.proto !== l.proto || x.host !== l.host || x.port !== l.port || x.user !== l.user || x.pass !== l.pass;
      const uids = body.user_ids != null ? JSON.stringify(idList(body.user_ids)) : l.user_ids;
      const st = [env.DB.prepare("UPDATE landings SET name=?,enabled=?,proto=?,host=?,port=?,user=?,pass=?,info=?,user_ids=? WHERE id=?")
        .bind(name, on, x.proto, x.host, x.port, x.user, x.pass, changed ? "{}" : l.info, uids, l.id)];
      if (changed) st.push(bump(true)); else if (uids !== l.user_ids) st.push(bump());
      await env.DB.batch(st);
      if (changed) await event(env, l.server_id, on !== l.enabled ? `${on ? "启用" : "停用"}出口代理「${name}」` : `修改出口代理「${name}」${x.host}:${x.port}`);
      return json({ ok: true });
    }
  }

  if ((r = p.match(/^\/api\/servers\/(\d+)\/relays$/)) && m === "POST") {
    const s = await env.DB.prepare("SELECT id, name FROM servers WHERE id=?").bind(+r[1]).first();
    if (!s) return bad("没有这个节点", 404);
    const n = (await env.DB.prepare("SELECT COUNT(*) c FROM relays WHERE server_id=?").bind(s.id).first()).c;
    if (n >= 20) return bad("一个节点最多 20 条加速线路");
    if (body.sub_url != null) {
      const a = airportInput(body);
      if (a.err) return bad(a.err);
      if (!(await ensureSs(env, s))) return bad("节点还没准备好，等节点上线后再试");
      const name = String(body.name || "").trim().slice(0, 30) || "机场中转";
      const info = await probeAirport(a.url, a.filter);
      await env.DB.prepare("INSERT INTO relays (server_id,via_id,name,host,port,all_users,user_ids,info,sub_url,filter,created_at) VALUES (?,NULL,?,'',0,?,?,?,?,?,?)")
        .bind(s.id, name, body.all_users === false ? 0 : 1, JSON.stringify(idList(body.user_ids)), JSON.stringify(info), a.url, a.filter, now()).run();
      await event(env, s.id, `添加加速线路「${name}」：机场订阅做前置${info.ok ? `（${info.matched} 个节点可用）` : `（${info.err}）`}`);
      return json({ ok: true, info });
    }
    let via = null, host = "", port = 0;
    if (body.via_id) {
      via = await env.DB.prepare("SELECT * FROM servers WHERE id=?").bind(+body.via_id).first();
      if (!via || via.id === s.id) return bad("请选择另一个节点做中转");
      const busy = new Set(JSON.parse(via.busy_ports || "[]"));
      (await env.DB.prepare("SELECT port FROM routes WHERE server_id=?").bind(via.id).all()).results.forEach((x) => busy.add(x.port));
      (await env.DB.prepare("SELECT port FROM relays WHERE via_id=?").bind(via.id).all()).results.forEach((x) => busy.add(x.port));
      do { port = randInt(20000, 60000); } while (busy.has(port));
    } else {
      const x = parseEntry(body.entry);
      if (!x) return bad("入口格式不对，填 地址:端口，例如 hk.example.com:30001");
      host = x.host; port = x.port;
    }
    const name = String(body.name || "").trim().slice(0, 30) || (via ? `${via.name}中转` : `中转${n + 1}`);
    const st = [env.DB.prepare("INSERT INTO relays (server_id,via_id,name,host,port,all_users,user_ids,created_at) VALUES (?,?,?,?,?,?,?,?)")
      .bind(s.id, via ? via.id : null, name, host, port, body.all_users === false ? 0 : 1, JSON.stringify(idList(body.user_ids)), now()),
      env.DB.prepare("UPDATE servers SET version=version+1, actions=? WHERE id=?").bind(JSON.stringify(["test_relays"]), s.id)];
    if (via) st.push(env.DB.prepare("UPDATE servers SET version=version+1 WHERE id=?").bind(via.id));
    await env.DB.batch(st);
    await event(env, s.id, via ? `添加加速线路「${name}」：经节点「${via.name}」端口 ${port}` : `添加加速线路「${name}」：${host}:${port}（第三方，直连端口已固定）`);
    return json({ ok: true });
  }
  if ((r = p.match(/^\/api\/relays\/(\d+)$/))) {
    const x = await env.DB.prepare("SELECT * FROM relays WHERE id=?").bind(+r[1]).first();
    if (!x) return bad("没有这条加速线路", 404);
    const bump = [env.DB.prepare("UPDATE servers SET version=version+1, actions=? WHERE id=?").bind(JSON.stringify(["test_relays"]), x.server_id)];
    if (x.via_id) bump.push(env.DB.prepare("UPDATE servers SET version=version+1 WHERE id=?").bind(x.via_id));
    if (m === "DELETE") {
      await env.DB.batch([env.DB.prepare("DELETE FROM relays WHERE id=?").bind(x.id), ...bump]);
      await event(env, x.server_id, `删除加速线路「${x.name}」`);
      return json({ ok: true });
    }
    if (m === "PATCH" && x.sub_url) {
      const a = airportInput(body, x);
      if (a.err) return bad(a.err);
      const name = body.name != null ? String(body.name).trim().slice(0, 30) || x.name : x.name;
      const on = body.enabled == null ? x.enabled : body.enabled ? 1 : 0;
      const all = body.all_users == null ? x.all_users : body.all_users ? 1 : 0;
      const uids = body.user_ids != null ? JSON.stringify(idList(body.user_ids)) : x.user_ids;
      const reprobe = body.probe || a.url !== x.sub_url || a.filter !== x.filter;
      const info = reprobe ? JSON.stringify(await probeAirport(a.url, a.filter)) : x.info;
      await env.DB.prepare("UPDATE relays SET name=?,enabled=?,all_users=?,user_ids=?,sub_url=?,filter=?,info=? WHERE id=?")
        .bind(name, on, all, uids, a.url, a.filter, info, x.id).run();
      if (on && !x.enabled) await ensureSs(env, { id: x.server_id });
      if (on !== x.enabled) await event(env, x.server_id, `${on ? "启用" : "停用"}加速线路「${name}」`);
      return json({ ok: true, info: JSON.parse(info) });
    }
    if (m === "PATCH") {
      const name = body.name != null ? String(body.name).trim().slice(0, 30) || x.name : x.name;
      const on = body.enabled == null ? x.enabled : body.enabled ? 1 : 0;
      let host = x.host, port = x.port;
      if (body.entry != null && !x.via_id) { const e = parseEntry(body.entry); if (!e) return bad("入口格式不对，填 地址:端口"); host = e.host; port = e.port; }
      const all = body.all_users == null ? x.all_users : body.all_users ? 1 : 0;
      const uids = body.user_ids != null ? JSON.stringify(idList(body.user_ids)) : x.user_ids;
      const changed = on !== x.enabled || host !== x.host || port !== x.port;
      await env.DB.batch([env.DB.prepare("UPDATE relays SET name=?,enabled=?,host=?,port=?,all_users=?,user_ids=?,info=? WHERE id=?")
        .bind(name, on, host, port, all, uids, changed ? "{}" : x.info, x.id), ...(changed ? bump : [])]);
      if (changed) await event(env, x.server_id, on !== x.enabled ? `${on ? "启用" : "停用"}加速线路「${name}」` : `修改加速线路「${name}」：${host}:${port}`);
      return json({ ok: true });
    }
  }

  if ((r = p.match(/^\/api\/routes\/(\d+)$/)) && m === "PATCH") {
    const rt = await env.DB.prepare("SELECT * FROM routes WHERE id=?").bind(+r[1]).first();
    if (!rt) return bad("没有这条线路", 404);
    if (rt.kind === "ss" && body.reset_key) {
      const p = JSON.parse(rt.params);
      p.key = ssKey();
      await env.DB.batch([
        env.DB.prepare("UPDATE routes SET params=? WHERE id=?").bind(JSON.stringify(p), rt.id),
        env.DB.prepare("UPDATE servers SET version=version+1 WHERE id=?").bind(rt.server_id),
      ]);
      await event(env, rt.server_id, "链式落地（Shadowsocks）已重置密钥，客户端里的旧配置失效");
    }
    const on = body.enabled == null ? rt.enabled : body.enabled ? 1 : 0;
    if (on !== rt.enabled) {
      await env.DB.batch([
        env.DB.prepare("UPDATE routes SET enabled=? WHERE id=?").bind(on, rt.id),
        env.DB.prepare("UPDATE servers SET version=version+1 WHERE id=?").bind(rt.server_id),
      ]);
      const label = { reality: "直连线路（Reality）", reality2: "备用直连端口", hy2: "UDP 直连（Hysteria2）", cf: "CDN 线路（XHTTP）", cfws: "CDN 线路（WebSocket）", ss: "链式落地（Shadowsocks）" }[rt.kind] || rt.kind;
      if (rt.kind === "reality") await bumpVias(env, rt.server_id);
      await event(env, rt.server_id, `${on ? "打开" : "关闭"}了${label}`);
    }
    return json({ ok: true });
  }

  if (p === "/api/users" && m === "POST") {
    const name = String(body.name || "").trim().slice(0, 40);
    if (!name) return bad("请填写名称");
    const sv = serverScope(body.servers);
    if (sv === false) return bad("至少选择一个节点");
    const ins = await env.DB.prepare("INSERT INTO users (name, uuid, sub_token, created_at, server_ids) VALUES (?,?,?,?,?)")
      .bind(name, crypto.randomUUID(), rand(24), now(), sv).run();
    await bumpAll(env);
    return json({ ok: true, id: ins.meta.last_row_id });
  }
  if ((r = p.match(/^\/api\/users\/(\d+)$/))) {
    const id = +r[1];
    if (m === "PATCH") {
      if (body.enabled != null) await env.DB.prepare("UPDATE users SET enabled=? WHERE id=?").bind(body.enabled ? 1 : 0, id).run();
      if (body.name) await env.DB.prepare("UPDATE users SET name=? WHERE id=?").bind(String(body.name).slice(0, 40), id).run();
      if (body.quota_gb != null) {
        const gb = Math.max(0, +body.quota_gb || 0);
        await env.DB.prepare("UPDATE users SET quota=? WHERE id=?").bind(Math.round(gb * 1024 ** 3), id).run();
      }
      if (body.expire_at != null) await env.DB.prepare("UPDATE users SET expire_at=? WHERE id=?").bind(Math.max(0, +body.expire_at || 0), id).run();
      if (body.ip_limit != null) await env.DB.prepare("UPDATE users SET ip_limit=? WHERE id=?").bind(Math.min(999, Math.max(0, Math.floor(+body.ip_limit) || 0)), id).run();
      if (body.reset_day != null) {             // 改了重置日从今天重新算起，不会马上清零
        const d = Math.min(31, Math.max(0, Math.floor(+body.reset_day) || 0));
        await env.DB.prepare("UPDATE users SET reset_day=?, reset_at=? WHERE id=? AND reset_day!=?").bind(d, today(), id, d).run();
      }
      if (body.reset_traffic) await env.DB.prepare("UPDATE users SET up=0, down=0 WHERE id=?").bind(id).run();
      if (body.servers !== undefined) {
        const sv = serverScope(body.servers);
        if (sv === false) return bad("至少选择一个节点");
        await env.DB.prepare("UPDATE users SET server_ids=? WHERE id=?").bind(sv, id).run();
      }
      if (Array.isArray(body.lands)) {          // 这个用户能用哪些落地：改各落地的 user_ids
        const want = new Set(idList(body.lands));
        for (const l of (await env.DB.prepare("SELECT id, user_ids FROM landings").all()).results) {
          const ids = new Set(JSON.parse(l.user_ids || "[]"));
          const had = ids.has(id);
          if (want.has(l.id) === had) continue;
          want.has(l.id) ? ids.add(id) : ids.delete(id);
          await env.DB.prepare("UPDATE landings SET user_ids=? WHERE id=?").bind(JSON.stringify([...ids]), l.id).run();
        }
      }
      if (Array.isArray(body.relays)) {         // 指定用户的中转入口
        const want = new Set(idList(body.relays));
        for (const x of (await env.DB.prepare("SELECT id, user_ids FROM relays WHERE all_users=0").all()).results) {
          const ids = new Set(JSON.parse(x.user_ids || "[]"));
          if (want.has(x.id) === ids.has(id)) continue;
          want.has(x.id) ? ids.add(id) : ids.delete(id);
          await env.DB.prepare("UPDATE relays SET user_ids=? WHERE id=?").bind(JSON.stringify([...ids]), x.id).run();
        }
      }
      await bumpAll(env);
      await refreshBlocked(env);
      return json({ ok: true });
    }
    if (m === "DELETE") {
      await env.DB.prepare("DELETE FROM users WHERE id=?").bind(id).run();
      await bumpAll(env);
      return json({ ok: true });
    }
  }
  if ((r = p.match(/^\/api\/users\/(\d+)\/preview$/)) && m === "GET") {
    // 订阅内容预览：这个用户的订阅里会出现哪些节点（同名的 XHTTP / WebSocket 只算一个）
    const u = await env.DB.prepare("SELECT * FROM users WHERE id=?").bind(+r[1]).first();
    if (!u) return bad("没有这个用户", 404);
    const seen = new Set(), nodes = [];
    for (const n of await nodeList(env, u)) if (!seen.has(n.name)) { seen.add(n.name); nodes.push({ name: n.name, clash: n.t === "chain" }); }
    return json({ nodes });
  }
  if ((r = p.match(/^\/api\/users\/(\d+)\/reset$/)) && m === "POST") {
    // 换订阅地址和 UUID：旧链接、旧节点全部失效
    await env.DB.prepare("UPDATE users SET uuid=?, sub_token=?, sub_info='{}' WHERE id=?").bind(crypto.randomUUID(), rand(24), +r[1]).run();
    await bumpAll(env);
    return json({ ok: true });
  }

  if (p === "/api/settings/telegram" && m === "POST") {
    if (body.clear) { await setSetting(env, "tg_token", null); await setSetting(env, "tg_chat", null); return json({ ok: true }); }
    const token = String(body.token || "").trim();
    if (token && !/^\d+:[\w-]{30,}$/.test(token)) return bad("机器人令牌格式不对");
    if (token) await setSetting(env, "tg_token", token);
    if (body.chat != null) await setSetting(env, "tg_chat", String(body.chat).trim() || null);
    return json({ ok: true });
  }
  if (p === "/api/settings/telegram/detect" && m === "POST") {
    const token = await setting(env, "tg_token");
    if (!token) return bad("先保存机器人令牌");
    const d = await fetch(`https://api.telegram.org/bot${token}/getUpdates`).then((r) => r.json()).catch(() => ({}));
    if (!d.ok) return bad("令牌无效：" + (d.description || "连不上 Telegram"));
    const msgs = (d.result || []).map((u) => u.message || u.channel_post || u.my_chat_member).filter(Boolean);
    const last = msgs[msgs.length - 1];
    if (!last) return bad("没找到消息：先在 Telegram 里给机器人发一句话，再点检测");
    await setSetting(env, "tg_chat", last.chat.id);
    return json({ chat: String(last.chat.id) });
  }
  if (p === "/api/settings/cloudflare" && m === "POST") {
    if (body.clear) { await setSetting(env, "cf_token", null); return json({ ok: true }); }
    const token = String(body.token || "").trim();
    if (!token) return bad("请填写令牌");
    const v = await fetch("https://api.cloudflare.com/client/v4/user/tokens/verify", { headers: { authorization: `Bearer ${token}` } }).then((r) => r.json()).catch(() => ({}));
    if (!v.success) return bad("令牌无效：" + (v.errors?.[0]?.message || "验证失败"));
    await setSetting(env, "cf_token", token);
    return json({ ok: true });
  }
  if (p === "/api/settings/globalping" && m === "POST") {
    if (body.clear) { await setSetting(env, "gp_token", null); return json({ ok: true }); }
    const token = String(body.token || "").trim();
    if (!token) return bad("请填写令牌");
    const r = await fetch("https://api.globalping.io/v1/limits", { headers: { authorization: `Bearer ${token}` } }).catch(() => null);
    if (!r) return bad("连不上 Globalping，稍后再试");
    if (r.status === 401 || r.status === 403) return bad("令牌无效");
    const d = await r.json().catch(() => ({}));
    await setSetting(env, "gp_token", token);
    return json({ ok: true, limit: d?.rateLimit?.measurements?.create?.limit || 0, credits: d?.credits?.remaining || 0 });
  }
  if (p === "/api/settings/status-key" && m === "POST") {
    // 只存哈希，明文只在生成时返回一次；重新生成后旧密钥立即失效
    if (body.clear) { await setSetting(env, "status_key", null); await event(env, null, "只读状态密钥已停用"); return json({ ok: true }); }
    const key = "nps_" + randHex(24);
    await setSetting(env, "status_key", await sha256(key));
    await event(env, null, "已生成新的只读状态密钥");
    return json({ key });
  }
  if (p === "/api/settings/telegram/test" && m === "POST") {
    const r = await notify(env, null, "测试消息：告警通道正常");
    return r.ok ? json({ ok: true }) : bad(r.error);
  }

  if (p === "/api/backup" && m === "GET") {
    const d = await exportBackup(env);
    const day = new Date(now() + 8 * 3600e3).toISOString().slice(0, 10);
    await event(env, null, `导出了备份（${d.tables.servers.length} 个节点、${d.tables.users.length} 个用户）`);
    return new Response(JSON.stringify(d, null, 1), { headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store",
      "content-disposition": `attachment; filename="nodepilot-backup-${day}.json"` } });
  }
  if (p === "/api/restore" && m === "POST") {
    try {
      const d = body.file?.app === "nodepilot-encrypted" ? await decryptBackup(body.file, body.password) : body;
      return json({ ok: true, counts: await restoreBackup(env, d, "导入了备份") });
    } catch (e) { return bad("导入失败：" + e.message); }
  }
  if (p === "/api/backups" && m === "GET")
    return json({ list: (await env.DB.prepare("SELECT id, at, kind, servers, users, length(data)*3/4 AS size FROM backups ORDER BY at DESC, id DESC").all()).results });
  if ((r = p.match(/^\/api\/backups\/(\d+)(\/restore)?$/)) && m === (r[2] ? "POST" : "GET")) {
    const row = await env.DB.prepare("SELECT * FROM backups WHERE id=?").bind(+r[1]).first();
    if (!row) return bad("这份备份已过期或不存在", 404);
    const d = await readBackup(row);
    if (r[2]) {
      try { return json({ ok: true, counts: await restoreBackup(env, d, `恢复了 ${bjDay(row.at)} 的备份`) }); } catch (e) { return bad("恢复失败：" + e.message); }
    }
    await event(env, null, `下载了 ${bjDay(row.at)} 的备份`);
    return new Response(JSON.stringify(d, null, 1), { headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store",
      "content-disposition": `attachment; filename="nodepilot-backup-${bjDay(row.at)}.json"` } });
  }
  if (p === "/api/settings/backup" && m === "POST") {
    if (body.clear) { for (const k of ["bk_key", "bk_sent", "bk_try", "bk_err"]) await setSetting(env, k, null); await event(env, null, "停用了 Telegram 加密备份", true); return json({ ok: true }); }
    if (body.password != null) {
      if (String(body.password).length < 12) return bad("备份密码至少 12 位");
      const salt = randHex(16);
      await setSetting(env, "bk_key", JSON.stringify({ salt, key: await pbkdf2(String(body.password), salt, BACKUP_ITER) }));
      await event(env, null, "设置了备份密码", true);
    }
    const x = await sendBackup(env);     // 设好后马上发一份，确认真的能收到
    return x.ok ? json({ ok: true }) : bad("发送失败：" + x.error);
  }
  if (p === "/api/update/check" && m === "POST") { await xrayReleases(env, true); return json({ latest: await latestVersion(env, true) }); }
  if (p === "/api/update/config" && m === "POST") {
    if (body.clear) { await setSetting(env, "gh_token", null); await setSetting(env, "gh_repo", null); return json({ ok: true }); }
    const repo = String(body.repo || "").trim().replace(/^https?:\/\/github\.com\//i, "").replace(/\.git$|\/$/g, "");
    if (!/^[\w.-]+\/[\w.-]+$/.test(repo)) return bad("仓库填 用户名/仓库名，例如 alice/nodepilot");
    const token = String(body.token || "").trim() || (await setting(env, "gh_token"));
    if (!token) return bad("请填 GitHub 令牌");
    try {
      const d = await gh(token, `/repos/${repo}`);
      if (!d.permissions?.push) return bad("这个令牌不能写入该仓库，创建令牌时要给 Contents 读写权限");
    } catch (e) { return bad(e.message); }
    await setSetting(env, "gh_token", token); await setSetting(env, "gh_repo", repo);
    await event(env, null, `面板更新：已连接 GitHub 仓库 ${repo}`);
    return json({ ok: true });
  }
  if (p === "/api/update/run" && m === "POST") {
    if (!UPSTREAM || UPSTREAM.includes("__")) return bad("这个面板不是从公开仓库部署的，不能在这里更新");
    let res;
    try { res = await runUpdate(env); } catch (e) { return bad("更新失败：" + e.message); }
    if (res.changed) await event(env, null, `面板更新：已把 ${res.version} 提交到 GitHub（${res.files} 个文件），Cloudflare 自动部署中`, true);
    return json(res);
  }
  if (p === "/api/agent-auto" && m === "POST") {
    await setSetting(env, "agent_auto", body.on ? null : "0");
    return json({ ok: true });
  }
  if (p === "/api/password" && m === "POST") {
    const stored = await pwHash(env);
    if (!(await checkPw(String(body.old || ""), stored))) return bad("原密码不对");
    if (String(body.new || "").length < 10) return bad("新密码至少 10 位");
    await env.DB.prepare("INSERT INTO settings (k,v) VALUES ('pw',?) ON CONFLICT(k) DO UPDATE SET v=excluded.v")
      .bind(await makePwHash(String(body.new))).run();
    await event(env, null, "面板密码已修改，其他设备的登录已失效", true);
    return json({ ok: true }, 200, { "set-cookie": await bumpSessions(env) });
  }
  if (p === "/api/sessions/revoke" && m === "POST") {
    await event(env, null, "已退出其他所有设备的登录", true);
    return json({ ok: true }, 200, { "set-cookie": await bumpSessions(env) });
  }
  if (p === "/api/2fa/setup" && m === "POST") {
    if (await setting(env, "totp_secret")) return bad("两步验证已经开启");
    const secret = b32encode(crypto.getRandomValues(new Uint8Array(20)));
    await setSetting(env, "totp_pending", secret);
    return json({ secret, uri: `otpauth://totp/NodePilot:${new URL(req.url).hostname}?secret=${secret}&issuer=NodePilot&digits=6&period=30` });
  }
  if (p === "/api/2fa/enable" && m === "POST") {
    const pending = await setting(env, "totp_pending");
    if (!pending) return bad("请先点“开启”");
    if (!(await totpCheck(env, pending, body.code))) return bad("验证码不对，确认手机时间准确后再试");
    await setSetting(env, "totp_secret", pending); await setSetting(env, "totp_pending", null);
    await event(env, null, "已开启两步验证", true);
    return json({ ok: true });
  }
  if (p === "/api/2fa/disable" && m === "POST") {
    const stored = await pwHash(env);
    const secret = await setting(env, "totp_secret");
    if (!secret) return bad("两步验证没有开启");
    if (!(await checkPw(String(body.password || ""), stored))) return bad("密码不对");
    if (!(await totpCheck(env, secret, body.code))) return bad("验证码不对或已用过，等下一个验证码再试");
    await setSetting(env, "totp_secret", null);
    await event(env, null, "已关闭两步验证", true);
    return json({ ok: true });
  }
  return bad("not found", 404);
}

// 请求里的节点范围：null = 全部节点（存 ''）；数组 = 指定节点（空数组不允许，返回 false）
function serverScope(v) {
  if (v === null || v === undefined || v === "all") return "";
  const ids = idList(v);
  return ids.length ? JSON.stringify(ids) : false;
}

async function bumpAll(env) {
  await env.DB.prepare("UPDATE servers SET version=version+1").run();
}

async function rotateReality(env, s, why, kinds = ["reality"], alert = false, force = false) {
  const busy = new Set(JSON.parse(s.busy_ports || "[]"));
  const routes = (await env.DB.prepare("SELECT * FROM routes WHERE server_id=?").bind(s.id).all()).results;
  routes.forEach((r) => busy.add(r.port));
  // 有第三方中转时直连端口固定：商家后台的转发目标改不了，自动换端口会让中转断掉
  if (!force && kinds.includes("reality") && (await hasThirdParty(env, s.id))) {
    kinds = kinds.filter((k) => k !== "reality");
    await event(env, s.id, `${why}：有第三方中转在用，直连端口保持不变（中转不受影响）`, alert);
  }
  const st = [], msg = [];
  for (const r of routes.filter((x) => kinds.includes(x.kind))) {
    let port;
    do { port = randInt(20000, 60000); } while (busy.has(port));
    busy.add(port);
    st.push(env.DB.prepare("UPDATE routes SET port=? WHERE id=?").bind(port, r.id));
    msg.push(`${{ hy2: "Hy2", reality2: "备用直连" }[r.kind] || "直连"}端口 ${r.port} → ${port}`);
  }
  if (!st.length) return;
  st.push(env.DB.prepare("UPDATE servers SET version=version+1 WHERE id=?").bind(s.id));
  await env.DB.batch(st);
  if (kinds.includes("reality")) await bumpVias(env, s.id);
  const tp = kinds.includes("reality") && (await hasThirdParty(env, s.id)) ? "。第三方中转的转发目标需要改成新端口" : "";
  await event(env, s.id, `${why}：${msg.join("，")}${tp}`, alert || !!tp);
}

/* ---------------- agent API ---------------- */
async function agentAuth(req, env) {
  const t = (req.headers.get("authorization") || "").replace(/^Bearer\s+/i, "");
  if (t.length < 20) return null;
  return env.DB.prepare("SELECT * FROM servers WHERE token_hash=?").bind(await sha256(t)).first();
}

async function ensureRoutes(env, s, busy) {
  const routes = (await env.DB.prepare("SELECT * FROM routes WHERE server_id=?").bind(s.id).all()).results;
  routes.forEach((r) => busy.add(r.port));
  const add = [];
  if (!routes.some((r) => r.kind === "reality")) {
    let port; do { port = randInt(20000, 60000); } while (busy.has(port));
    busy.add(port);
    add.push(env.DB.prepare("INSERT INTO routes (server_id, kind, port, params) VALUES (?,?,?,?)").bind(s.id, "reality", port, JSON.stringify({ sid: randHex(8) })));
  }
  if (!routes.some((r) => r.kind === "cf")) {
    const port = CF_PORTS.find((p) => !busy.has(p));
    if (port) { busy.add(port); add.push(env.DB.prepare("INSERT INTO routes (server_id, kind, port, params) VALUES (?,?,?,?)").bind(s.id, "cf", port, JSON.stringify({ path: "/" + randHex(8) }))); }
  }
  if (!routes.some((r) => r.kind === "cfws")) {
    const port = CF_PORTS.find((p) => !busy.has(p));
    if (port) { busy.add(port); add.push(env.DB.prepare("INSERT INTO routes (server_id, kind, port, params) VALUES (?,?,?,?)").bind(s.id, "cfws", port, JSON.stringify({ path: "/" + randHex(8) }))); }
  }
  if (!routes.some((r) => r.kind === "hy2")) {
    let port; do { port = randInt(20000, 60000); } while (busy.has(port));
    busy.add(port);
    // Hy2（UDP/QUIC）比 Reality 更容易被识别，默认关闭，需要时在面板里打开
    add.push(env.DB.prepare("INSERT INTO routes (server_id, kind, port, params, enabled) VALUES (?,?,?,?,0)").bind(s.id, "hy2", port, JSON.stringify({ sni: "www.bing.com" })));
  }
  if (!routes.some((r) => r.kind === "reality2")) {
    let port; do { port = randInt(20000, 60000); } while (busy.has(port));
    busy.add(port);
    // 备用直连端口：和主端口共用密钥、目标站。主端口被封时客户端直接切过去，不用等更新订阅。默认关闭
    add.push(env.DB.prepare("INSERT INTO routes (server_id, kind, port, params, enabled) VALUES (?,?,?,?,0)").bind(s.id, "reality2", port, JSON.stringify({ sid: randHex(8) })));
  }
  // Shadowsocks 2022 入站：给机场节点 / 中转机做链式代理的落地（加密，不靠白名单）。不进订阅，默认关闭
  // 旧版的 SOCKS5 入站（明文）直接改成 SS，沿用端口，保持关闭
  const oldSocks = routes.find((r) => r.kind === "socks");
  const ssParams = () => JSON.stringify({ method: SS_METHOD, key: ssKey() });
  if (oldSocks) add.push(env.DB.prepare("UPDATE routes SET kind='ss', params=?, enabled=0 WHERE id=?").bind(ssParams(), oldSocks.id));
  else if (!routes.some((r) => r.kind === "ss")) {
    let port; do { port = randInt(20000, 60000); } while (busy.has(port));
    busy.add(port);
    add.push(env.DB.prepare("INSERT INTO routes (server_id, kind, port, params, enabled) VALUES (?,?,?,?,0)").bind(s.id, "ss", port, ssParams()));
  }
  if (add.length) {
    add.push(env.DB.prepare("UPDATE servers SET version=version+1 WHERE id=?").bind(s.id));
    await env.DB.batch(add);
    await event(env, s.id, "自动创建线路");
  }
}

// CDN 检测的错误（空 = 正常）；只有一种传输失败时注明是哪种
function cdnErr(i) {
  if (i.err) return i.err;
  const all = Object.entries(i.lines || {}), bad = all.filter(([, x]) => !x.ok);
  if (!bad.length) return "";
  return bad[0][1].err + (bad.length < all.length ? `（仅 ${bad[0][0] === "cf" ? "XHTTP" : "WebSocket"}）` : "");
}
// CDN 已确认整条不通（连续 2 轮，且没有一种传输能用）
function cdnDown(s) {
  const i = JSON.parse(s.cdn_info || "{}");
  return i.fails >= 2 && !Object.values(i.lines || {}).some((x) => x.ok);
}

// 同时在线 IP 数连续 10 分钟超过用户的上限才提醒（手机切换网络会短暂多算），同一个用户一天最多一次。只提醒，不断开
async function watchIps(env, s, active) {
  if (!Object.values(active).some((x) => x.n > 1)) return;
  const old = JSON.parse(s.online || "{}");
  for (const u of (await env.DB.prepare("SELECT id, name, ip_limit, warned FROM users WHERE ip_limit>0").all()).results) {
    const x = active[u.id];
    if (!x || !(x.n > u.ip_limit)) continue;
    x.over = old[u.id]?.over || now();
    const w = JSON.parse(u.warned || "{}");
    if (now() - x.over < 600e3 || now() - (w.ip || 0) < 864e5) continue;
    await env.DB.prepare("UPDATE users SET warned=json_set(warned,'$.ip',?) WHERE id=?").bind(now(), u.id).run();
    await event(env, s.id, `用户「${u.name}」同时有 ${x.n} 个 IP 在线，超过上限 ${u.ip_limit}，订阅可能被转给了别人`, true);
  }
}

async function agentHello(req, env, s) {
  const b = await req.json().catch(() => ({}));
  const busy = new Set((Array.isArray(b.busy_ports) ? b.busy_ports : []).map(Number).filter(Number.isFinite));
  const pub = ip4.test(b.public_ip || "") ? b.public_ip : s.public_ip;
  const ipChanged = s.public_ip && pub && pub !== s.public_ip;
  // 服务器资源（CPU、内存、网速、连接数，近 15 分钟）随心跳一起写，不额外占写入额度
  const mt = b.metrics && typeof b.metrics === "object" ? JSON.stringify({ static: b.metrics.static || {}, hist: (Array.isArray(b.metrics.hist) ? b.metrics.hist : []).slice(-90) }) : null;
  const active = {};   // 在线用户：{用户 id: 最近有流量的时间}
  for (const [k, sec] of Object.entries(b.active && typeof b.active === "object" ? b.active : {}).slice(0, 500))
    if (+k > 0 && Number.isInteger(+k) && +sec >= 0) active[+k] = { t: now() - Math.round(+sec * 1000) };
  for (const [k, n] of Object.entries(b.ips && typeof b.ips === "object" ? b.ips : {}).slice(0, 500))
    if (active[k] && Number.isInteger(+n) && +n > 0) active[k].n = +n;
  await watchIps(env, s, active);
  await env.DB.prepare(`UPDATE servers SET last_seen=?, public_ip=?, agent_version=?, xray_version=?, xray_running=?,
    applied_version=?, last_error=?, busy_ports=?, metrics=COALESCE(?, metrics), online=?, status=CASE WHEN status='new' THEN 'ok' ELSE status END WHERE id=?`)
    .bind(now(), pub, String(b.agent_version || ""), String(b.xray_version || ""), b.xray_running ? 1 : 0,
      +b.applied_version || 0, b.error ? String(b.error).slice(0, 500) : null, JSON.stringify([...busy]), mt && mt.length < 20000 ? mt : null, JSON.stringify(active), s.id).run();
  if (b.targets && typeof b.targets === "object") {
    const t = JSON.stringify(b.targets);   // agent 每次心跳都带，只有变了才写库（省 D1 写入额度）
    if (t.length < 8000 && t !== s.target_info) await env.DB.prepare("UPDATE servers SET target_info=? WHERE id=?").bind(t, s.id).run();
  }
  if (b.gp && typeof b.gp === "object") {   // Globalping 额度状态，变了才写
    const g = JSON.stringify({ auth: !!b.gp.auth, bad: !!b.gp.bad, low_at: +b.gp.low_at || 0 });
    if (g !== s.gp_info) await env.DB.prepare("UPDATE servers SET gp_info=? WHERE id=?").bind(g, s.id).run();
  }
  await ensureRoutes(env, s, busy);
  if (ipChanged) await onIpChange(env, s, s.public_ip, pub);
  if (s.xray_version && b.xray_version && String(b.xray_version) !== s.xray_version) await event(env, s.id, `Xray 内核已切换：${s.xray_version} → ${b.xray_version}`);

  // agent 生成的 Reality 公钥、选定的伪装站点
  if (b.keys && typeof b.keys === "object") {
    for (const [rid, k] of Object.entries(b.keys)) {
      const r = await env.DB.prepare("SELECT * FROM routes WHERE id=? AND server_id=?").bind(+rid, s.id).first();
      if (!r) continue;
      const p = JSON.parse(r.params);
      if ((r.kind === "reality" || r.kind === "reality2") && (p.pbk !== k.pbk || p.sni !== k.sni)) {
        if (r.kind === "reality" && p.sni && k.sni && p.sni !== k.sni && p.pbk === k.pbk) {
          const sw = b.targets?.last_switch;
          const why = sw && sw.to === k.sni ? `（${String(sw.why).slice(0, 100)}）` : "";
          await event(env, s.id, `Reality 目标站已更换：${p.sni} → ${k.sni}${why}，${sw?.to === k.sni && sw.keep ? "旧订阅 14 天内继续可用" : "客户端更新订阅后生效"}`, true);
        }
        p.pbk = String(k.pbk || "").slice(0, 64); p.sni = String(k.sni || "").slice(0, 100);
        await env.DB.prepare("UPDATE routes SET params=? WHERE id=?").bind(JSON.stringify(p), r.id).run();
      } else if (r.kind === "hy2" && k.pin && p.pin !== k.pin) {
        p.pin = String(k.pin).slice(0, 100);
        await env.DB.prepare("UPDATE routes SET params=? WHERE id=?").bind(JSON.stringify(p), r.id).run();
      }
    }
  }

  // 落地检测结果：通 → 不通、不通 → 通 时发告警
  if (b.lands && typeof b.lands === "object") {
    const ls = (await env.DB.prepare("SELECT id,name,info FROM landings WHERE server_id=?").bind(s.id).all()).results;
    for (const l of ls) {
      const x = b.lands[l.id];
      if (!x || typeof x !== "object") continue;
      const old = JSON.parse(l.info || "{}");
      const info = { ok: !!x.ok, ip: ip4.test(x.ip || "") ? x.ip : "", ms: Math.round(+x.ms || 0), err: String(x.err || "").slice(0, 120), at: +x.at || now() };
      if (info.at === old.at) continue;
      await env.DB.prepare("UPDATE landings SET info=? WHERE id=?").bind(JSON.stringify(info), l.id).run();
      if (old.ok === true && !info.ok) await event(env, s.id, `出口代理「${l.name}」不可达：${info.err || "连接失败"}`, true);
      else if (old.ok === false && info.ok) await event(env, s.id, `出口代理「${l.name}」已恢复，出口 ${info.ip}`, true);
    }
  }

  // 中转入口检测结果（落地 agent 经入口做 TLS 握手）
  if (b.relays && typeof b.relays === "object") {
    const rs = (await env.DB.prepare("SELECT id,name,info FROM relays WHERE server_id=?").bind(s.id).all()).results;
    for (const x of rs) {
      const y = b.relays[x.id];
      if (!y || typeof y !== "object") continue;
      const old = JSON.parse(x.info || "{}");
      const info = { ok: !!y.ok, ms: Math.round(+y.ms || 0), err: String(y.err || "").slice(0, 120), at: +y.at || now() };
      if (info.at === old.at) continue;
      await env.DB.prepare("UPDATE relays SET info=? WHERE id=?").bind(JSON.stringify(info), x.id).run();
      if (old.ok === true && !info.ok) await event(env, s.id, `加速线路「${x.name}」不可达：${info.err || "连接失败"}`, true);
      else if (old.ok === false && info.ok) await event(env, s.id, `加速线路「${x.name}」已恢复`, true);
    }
  }

  // CDN 线路检测结果（agent 从 VPS 经 Cloudflare 绕回本机 Xray）：连续 2 轮失败才告警
  if (b.cdn && typeof b.cdn === "object" && b.cdn.at) {
    const cur = await env.DB.prepare("SELECT cf_host, cdn_info FROM servers WHERE id=?").bind(s.id).first();
    const old = JSON.parse(cur.cdn_info || "{}"), y = b.cdn;
    if (y.host === cur.cf_host && +y.at !== old.at) {
      const lines = {};
      for (const k of ["cf", "cfws"]) if (y.lines?.[k]) lines[k] = { ok: !!y.lines[k].ok, ms: Math.round(+y.lines[k].ms || 0), err: String(y.lines[k].err || "").slice(0, 120) };
      const info = { host: y.host, at: +y.at || now(), dns: ["proxied", "direct", "none"].includes(y.dns) ? y.dns : "", err: String(y.err || "").slice(0, 120), lines };
      const err = cdnErr(info);
      info.fails = err ? (old.fails || 0) + 1 : 0;
      await env.DB.prepare("UPDATE servers SET cdn_info=? WHERE id=?").bind(JSON.stringify(info), s.id).run();
      if (info.fails === 2) await event(env, s.id, `CDN 线路不可用：${err}`, true);
      else if (!err && old.fails >= 2) await event(env, s.id, "CDN 线路已恢复", true);
    }
  }

  // 告警：重新上线、xray 挂了 / 恢复
  const alerts = JSON.parse(s.alerts || "{}");
  let changed = false;
  if (alerts.offline) { delete alerts.offline; changed = true; await event(env, s.id, "节点重新上线", true); }
  if (!!b.xray_stopped !== !!s.xray_stopped) await env.DB.prepare("UPDATE servers SET xray_stopped=? WHERE id=?").bind(b.xray_stopped ? 1 : 0, s.id).run();
  if ((+b.applied_version || 0) > 0 && !b.xray_running && !b.xray_stopped && !alerts.xray) {
    alerts.xray = 1; changed = true; await event(env, s.id, "Xray 没在运行" + (b.error ? `：${String(b.error).slice(0, 200)}` : ""), true);
  } else if (b.xray_running && alerts.xray) { delete alerts.xray; changed = true; await event(env, s.id, "Xray 已恢复运行", true); }
  if (changed) await env.DB.prepare("UPDATE servers SET alerts=? WHERE id=?").bind(JSON.stringify(alerts), s.id).run();

  // agent 落后于面板自带的版本：自动让它升级（可在设置里关掉）。
  // 面板刚更新时各地陆续生效，agent 可能下载到旧文件，升级完还是旧版：10 分钟后重试，试过 3 次再改成 6 小时一次。
  // 这个版本还没试过就马上升，不管上次升级（到别的版本）是什么时候
  const av = String(b.agent_version || "");
  const upg = alerts.upg?.v === AGENT_LATEST ? alerts.upg.n : 0;
  if (av && verLt(av, AGENT_LATEST) && !verLt(av, AGENT_SELF_UPGRADE) && now() - (s.upgrade_at || 0) > (!upg ? 0 : upg < 3 ? 10 * 60e3 : 6 * 3600e3)
      && (await setting(env, "agent_auto")) !== "0") {
    const acts = new Set(JSON.parse((await env.DB.prepare("SELECT actions FROM servers WHERE id=?").bind(s.id).first()).actions)); acts.add("upgrade");
    await env.DB.prepare("UPDATE servers SET actions=?, upgrade_at=?, alerts=json_set(alerts,'$.upg',json(?)) WHERE id=?")
      .bind(JSON.stringify([...acts]), now(), JSON.stringify({ v: AGENT_LATEST, n: upg + 1 }), s.id).run();
    if (!upg) await event(env, s.id, `Agent 自动升级：${av} → ${AGENT_LATEST}`);
  } else if (alerts.upg && av && !verLt(av, AGENT_LATEST)) await env.DB.prepare("UPDATE servers SET alerts=json_remove(alerts,'$.upg') WHERE id=?").bind(s.id).run();
  const cur = await env.DB.prepare("SELECT version, actions FROM servers WHERE id=?").bind(s.id).first();
  const out = { version: cur.version, actions: JSON.parse(cur.actions), gp_token: (await setting(env, "gp_token")) || "" };
  if (out.actions.length) await env.DB.prepare("UPDATE servers SET actions='[]' WHERE id=?").bind(s.id).run();
  if ((+b.applied_version || 0) !== cur.version || b.want_config) {
    const routes = (await env.DB.prepare("SELECT id, kind, port, params FROM routes WHERE server_id=? AND enabled=1").bind(s.id).all()).results;
    if (!routes.some((r) => r.kind === "reality")) routes.splice(0, routes.length, ...routes.filter((r) => r.kind !== "reality2"));   // 主端口关了，备用端口也不开
    const all = (await env.DB.prepare("SELECT id, name, uuid, server_ids FROM users WHERE enabled=1 AND blocked=''").all()).results
      .filter((u) => userOn(u, s.id)).map(({ server_ids, ...u }) => u);
    const users = [...all];
    const srv = await env.DB.prepare("SELECT cf_host, target_extra FROM servers WHERE id=?").bind(s.id).first();
    const lands = (await env.DB.prepare("SELECT id, proto, host, port, user, pass, salt, user_ids FROM landings WHERE server_id=? AND enabled=1").bind(s.id).all()).results;
    for (const l of lands) for (const u of all.filter((x) => landFor(l, x.id))) users.push({ id: u.id, name: u.name, uuid: await landUuid(u, l), lid: l.id });
    // 本节点给别的节点做中转：端口转发到落地的直连 Reality 端口
    const relays_in = (await env.DB.prepare(`SELECT r.id, r.port, s.public_ip AS dest, rt.port AS dport FROM relays r
      JOIN servers s ON s.id=r.server_id JOIN routes rt ON rt.server_id=r.server_id AND rt.kind='reality' AND rt.enabled=1
      WHERE r.via_id=? AND r.enabled=1 AND s.public_ip IS NOT NULL`).bind(s.id).all()).results;
    // 本节点是落地：经各中转入口做 TLS 握手，检查整条链路
    const relay_checks = (await env.DB.prepare(`SELECT r.id, CASE WHEN r.via_id IS NULL THEN r.host ELSE v.public_ip END AS host, r.port FROM relays r
      LEFT JOIN servers v ON v.id=r.via_id WHERE r.server_id=? AND r.enabled=1 AND r.sub_url=''`).bind(s.id).all()).results.filter((x) => x.host);
    out.config = { version: cur.version, cf_host: srv.cf_host, target_extra: srv.target_extra.split(/\s+/).filter(Boolean), routes: routes.map((r) => ({ ...r, params: JSON.parse(r.params) })), users,
      lands: lands.map(({ salt, user_ids, ...l }) => l), relays_in, relay_checks };
  }
  return json(out);
}

const UNSTABLE_LONG = 24 * 3600 * 1000;   // 直连不稳定持续多久才提醒
function portVerdict(x) {
  if (!x.in_tot || x.in_ok * 2 < x.in_tot) return "closed";
  // 国内大多能连上端口、但多数握手失败：回程被丢包（换端口没用，按直连不稳定处理）
  if (x.cn_tcp != null && x.cn_tot && x.cn_ok * 2 < x.cn_tot && x.cn_tcp * 2 >= x.cn_tot) return "throttled";
  if (x.cn_tot && x.cn_ok * 5 <= x.cn_tot) return "blocked";
  if (x.cn_tot && x.cn_ok * 2 < x.cn_tot) return "partial";
  return "ok";
}

// 长轮询：最多等 25 秒，期间面板给这个节点下了新指令或改了配置就立刻返回，agent 收到后马上发心跳
async function agentWait(env, s) {
  const v0 = s.version;
  for (let i = 0; i < 12; i++) {
    const r = await env.DB.prepare("SELECT actions, version FROM servers WHERE id=?").bind(s.id).first();
    if (!r) break;
    if (r.actions !== "[]" || r.version !== v0) return json({ wake: true });
    await new Promise((ok) => setTimeout(ok, 2000));
  }
  return json({ wake: false });
}

// 给节点下一条指令，agent 几秒内收到
async function addAction(env, s, a) {
  const r = await env.DB.prepare("SELECT actions FROM servers WHERE id=?").bind(s.id).first();
  await env.DB.prepare("UPDATE servers SET actions=? WHERE id=?").bind(JSON.stringify([...new Set([...JSON.parse(r?.actions || "[]"), a])]), s.id).run();
}

async function agentCheck(req, env, s) {
  const b = await req.json().catch(() => ({}));
  const res = (Array.isArray(b.results) ? b.results : []).slice(0, 10).map((x) => ({
    port: +x.port, cn_ok: +x.cn_ok || 0, cn_tot: +x.cn_tot || 0, in_ok: +x.in_ok || 0, in_tot: +x.in_tot || 0,
    // agent ≥0.23.0：直连端口的国内结果是握手测试，cn_ok=握手成功、cn_tcp=能连上端口
    ...(x.cn_tcp != null ? { cn_tcp: Math.max(0, +x.cn_tcp || 0) } : {}),
    // 按运营商的直连测试结果：{"电信": [可达, 总数], ...}
    isp: Object.fromEntries(Object.entries(x.isp && typeof x.isp === "object" ? x.isp : {}).filter(([k, v]) => ["电信", "联通", "移动", "其他"].includes(k) && Array.isArray(v))
      .map(([k, v]) => [k, [Math.max(0, +v[0] || 0), Math.max(0, +v[1] || 0)]])),
  }));
  res.forEach((x) => (x.verdict = portVerdict(x)));
  const reality = await env.DB.prepare("SELECT * FROM routes WHERE server_id=? AND kind='reality'").bind(s.id).first();
  const ssh = res.find((x) => x.port === 22);
  const rr = reality && res.find((x) => x.port === reality.port);
  const bak = await env.DB.prepare("SELECT port FROM routes WHERE server_id=? AND kind='reality2' AND enabled=1").bind(s.id).first();
  const bakBlocked = !!bak && res.find((x) => x.port === bak.port)?.verdict === "blocked";
  const ctrlBad = !b.ctrl_tot || b.ctrl_ok * 2 < b.ctrl_tot;

  // 海外也完全连不上：不是被封，是云厂商安全组或 VPS 防火墙没放行端口（Xray 没运行时另有告警）
  const shut = !!rr && rr.in_tot >= 3 && !rr.in_ok && !!s.xray_running && !s.xray_stopped;
  // 改过 SSH 端口的 VPS，22 端口判断不了 IP 有没有被封：换了新端口马上又不通，就是 IP 受限，不再一直换端口
  const last = await env.DB.prepare("SELECT verdict, detail, at FROM checks WHERE server_id=? ORDER BY at DESC LIMIT 1").bind(s.id).first();
  const again = !!rr && ssh?.verdict === "closed" && (s.status === "ip_blocked"
    || (last?.verdict === "port_blocked" && now() - last.at < 3 * 3600e3 && !JSON.parse(last.detail).some((x) => x.port === rr.port)));

  let verdict = "unknown";
  if (shut) verdict = "closed";
  else if (!ctrlBad && rr && ssh) {
    if (rr.verdict === "throttled") verdict = "throttled";
    else if (rr.verdict === "blocked" && (ssh.verdict === "blocked" || again)) verdict = "ip_blocked";
    else if (rr.verdict === "blocked") verdict = "port_blocked";
    else if (rr.verdict === "ok" || rr.verdict === "partial") verdict = ssh.verdict === "blocked" ? "ip_blocked" : "ok";
  }
  await env.DB.prepare("INSERT INTO checks (server_id, at, verdict, detail) VALUES (?,?,?,?)").bind(s.id, now(), verdict, JSON.stringify(res)).run();
  await env.DB.prepare("DELETE FROM checks WHERE server_id=? AND id NOT IN (SELECT id FROM checks WHERE server_id=? ORDER BY at DESC LIMIT 200)").bind(s.id, s.id).run();

  // 端口没放行：马上复测一次，两次都不通才提醒；同一个端口只提醒一次
  const shutOld = JSON.parse(s.alerts || "{}").closed;
  if (shut) {
    const n = shutOld?.port === rr.port ? shutOld.n + 1 : 1;
    await env.DB.prepare("UPDATE servers SET alerts=json_set(alerts,'$.closed',json(?)) WHERE id=?").bind(JSON.stringify({ port: rr.port, n }), s.id).run();
    if (n === 1) await addAction(env, s, "check");
    if (n === 2) await event(env, s.id, `外网连不上直连端口 ${rr.port}：请在 VPS 服务商后台的安全组和 VPS 防火墙里放行 TCP 20000-60000`, true);
  } else if (shutOld && rr?.in_ok) {
    await env.DB.prepare("UPDATE servers SET alerts=json_remove(alerts,'$.closed') WHERE id=?").bind(s.id).run();
    if (shutOld.n >= 2) await event(env, s.id, "直连端口已放行，外网可以连上", true);
  }

  const prev = s.status;
  if (verdict === "port_blocked") {
    await rotateReality(env, s, "检测到直连端口被封，自动换端口", bakBlocked ? ["reality", "reality2"] : ["reality"], true);
    if (ssh.verdict === "closed") await addAction(env, s, "check");      // 马上测新端口，确认是端口还是 IP 的问题
    await env.DB.prepare("UPDATE servers SET status='ok', ok_streak=0, alerts=json_remove(alerts,'$.unstable') WHERE id=?").bind(s.id).run();
  } else if (verdict === "throttled" && prev === "ok" && s.ok_streak !== -1) {
    // 握手测试受国内晚高峰、探针自身网络影响大，第一次失败先不切，马上再测一次确认（ok_streak=-1 表示待确认）
    await env.DB.prepare("UPDATE servers SET ok_streak=-1 WHERE id=?").bind(s.id).run();
    await addAction(env, s, "check");
  } else if (verdict === "throttled") {
    // 直连不稳定：多半是线路时好时坏，几小时内会自己恢复。订阅保留直连、只把 CDN 排到前面，让客户端自己选；
    // 平时只记活动不推送，持续 24 小时才提醒
    const t = JSON.parse(s.alerts || "{}").unstable;
    if (prev !== "unstable" || !t) {
      await env.DB.prepare("UPDATE servers SET status='unstable', ok_streak=0, alerts=json_set(alerts,'$.unstable',json(?)) WHERE id=?").bind(JSON.stringify({ at: now() }), s.id).run();
      await event(env, s.id, `直连不稳定（国内 ${rr.cn_tcp}/${rr.cn_tot} 能连上端口，${rr.cn_ok} 个完成握手）${s.cf_host && !cdnDown(s) ? "，订阅已把 CDN 线路排到前面，直连保留" : ""}`);
    } else {
      const tell = !t.told && now() - t.at >= UNSTABLE_LONG;
      if (tell) t.told = 1;
      await env.DB.prepare("UPDATE servers SET ok_streak=0, alerts=json_set(alerts,'$.unstable',json(?)) WHERE id=?").bind(JSON.stringify(t), s.id).run();
      if (tell) await event(env, s.id, "直连已持续 24 小时不稳定，可能需要更换 IP 或线路", true);
    }
  } else if (verdict === "ip_blocked") {
    if (prev !== "ip_blocked") {
      await env.DB.prepare("UPDATE servers SET status='ip_blocked', ok_streak=0, version=version+1, alerts=json_remove(alerts,'$.unstable') WHERE id=?").bind(s.id).run();
      await event(env, s.id, "检测到 IP 受限，订阅已切到 CDN 线路。可到服务商后台更换 IP，换好后系统会自动识别新 IP", true);
    } else await env.DB.prepare("UPDATE servers SET ok_streak=0 WHERE id=?").bind(s.id).run();
  } else if (verdict === "ok") {
    if (bakBlocked) await rotateReality(env, s, "检测到备用直连端口被封，自动换端口", ["reality2"]);   // 主端口还能用，不推送
    if (prev === "ip_blocked" || prev === "unstable") {
      const streak = s.ok_streak + 1;
      if (streak >= 2) {
        const told = prev === "ip_blocked" || !!JSON.parse(s.alerts || "{}").unstable?.told;   // 没推送过异常，恢复也不推送
        await env.DB.prepare("UPDATE servers SET status='ok', ok_streak=0, version=version+1, alerts=json_remove(alerts,'$.unstable') WHERE id=?").bind(s.id).run();
        await event(env, s.id, "直连已恢复（连续 2 次检测正常）", told);
      } else await env.DB.prepare("UPDATE servers SET ok_streak=? WHERE id=?").bind(streak, s.id).run();
    } else if (prev !== "ok" || s.ok_streak) await env.DB.prepare("UPDATE servers SET status='ok', ok_streak=0 WHERE id=?").bind(s.id).run();
  }
  return json({ verdict });
}

async function agentTraffic(req, env, s) {
  const b = await req.json().catch(() => ({}));
  const all = (Array.isArray(b.items) ? b.items : []).slice(0, 500)
    .map((x) => ({ uid: +x.uid, up: Math.max(0, Math.floor(+x.up || 0)), down: Math.max(0, Math.floor(+x.down || 0)) }))
    .filter((x) => x.uid >= 0 && (x.up || x.down));
  const items = all.filter((x) => x.uid > 0);
  const extra = all.filter((x) => x.uid === 0);   // uid 0 = 不属于任何用户的流量（SOCKS5 落地），只算进服务器
  if (!all.length) return json({ ok: true });
  const day = today(), st = [];
  let su = 0, sd = 0;
  for (const x of extra) {
    su += x.up; sd += x.down;
    st.push(env.DB.prepare(`INSERT INTO traffic_daily (day, server_id, user_id, up, down) VALUES (?,?,0,?,?)
      ON CONFLICT(day, server_id, user_id) DO UPDATE SET up=up+excluded.up, down=down+excluded.down`).bind(day, s.id, x.up, x.down));
  }
  for (const x of items) {
    su += x.up; sd += x.down;
    st.push(env.DB.prepare("UPDATE users SET up=up+?, down=down+?, last_at=? WHERE id=?").bind(x.up, x.down, now(), x.uid));
    st.push(env.DB.prepare(`INSERT INTO traffic_daily (day, server_id, user_id, up, down) VALUES (?,?,?,?,?)
      ON CONFLICT(day, server_id, user_id) DO UPDATE SET up=up+excluded.up, down=down+excluded.down`).bind(day, s.id, x.uid, x.up, x.down));
  }
  st.push(env.DB.prepare("UPDATE servers SET up=up+?, down=down+? WHERE id=?").bind(su, sd, s.id));
  await env.DB.batch(st);
  await refreshBlocked(env);
  return json({ ok: true });
}

// 有新版本时记一条事件并推送一次（带更新内容）
async function checkUpdates(env) {
  await xrayReleases(env).catch(() => {});
  const v = await latestVersion(env).catch(() => null);
  if (!v || !verLt(PANEL_VERSION, v) || (await setting(env, "upd_notified")) === v) return;
  const hist = JSON.parse((await setting(env, "upd_latest")) || "{}").hist || [];
  const notes = hist.flatMap((x) => x.notes).slice(0, 6).map((n) => `· ${n}`).join("\n");
  await setSetting(env, "upd_notified", v);
  await event(env, null, `NodePilot 有新版本 v${v}（当前 v${PANEL_VERSION}），可在 设置 → 更新 里升级${notes ? "\n" + notes : ""}`, true);
}
async function cron(env) {
  await checkUpdates(env);
  const servers = (await env.DB.prepare("SELECT id, last_seen, alerts FROM servers WHERE status!='new'").all()).results;
  for (const s of servers) {
    const a = JSON.parse(s.alerts || "{}");
    if (s.last_seen && now() - s.last_seen > 3 * 60 * 1000 && !a.offline) {
      a.offline = 1;
      await env.DB.prepare("UPDATE servers SET alerts=? WHERE id=?").bind(JSON.stringify(a), s.id).run();
      await event(env, s.id, `节点离线（最后心跳 ${Math.round((now() - s.last_seen) / 60000)} 分钟前）`, true);
    }
  }
  await resetTraffic(env);
  await refreshBlocked(env);
  await warnUsers(env);
  const old = new Date(now() - 120 * 86400 * 1000).toISOString().slice(0, 10);
  await env.DB.prepare("DELETE FROM traffic_daily WHERE day<?").bind(old).run();
  await env.DB.prepare("DELETE FROM events WHERE id <= (SELECT MAX(id) FROM events) - 1000").run();
  await autoBackup(env).catch((e) => console.log("自动备份失败", e.message));
}

async function agentCfIps(req, env, s) {
  const b = await req.json().catch(() => ({}));
  const list = (Array.isArray(b.list) ? b.list : []).filter((x) => inCf(x.ip) && Number.isFinite(+x.ms)).slice(0, 10);
  if (!list.length) return bad("empty");
  const t = now();
  await env.DB.batch([
    env.DB.prepare("DELETE FROM cf_ips WHERE server_id=?").bind(s.id),
    ...list.map((x, i) => env.DB.prepare("INSERT INTO cf_ips (server_id, ip, ms, rank, at) VALUES (?,?,?,?,?)").bind(s.id, x.ip, Math.round(+x.ms), i + 1, t)),
  ]);
  delete CACHE.ips;
  return json({ ok: true });
}

/* ---------------- 订阅 ---------------- */
// 先算出节点清单（结构化），再按客户端输出 v2rayN 链接 / Clash(mihomo) YAML / sing-box JSON
async function nodeList(env, u) {
  const servers = (await env.DB.prepare("SELECT * FROM servers WHERE status!='new' ORDER BY id").all()).results;
  const head = [], tail = [];
  for (const s of servers) {
    if (!userOn(u, s.id)) continue;
    const routes = (await env.DB.prepare("SELECT * FROM routes WHERE server_id=? AND enabled=1").bind(s.id).all()).results;
    const by = (k) => routes.find((r) => r.kind === k);
    const re = by("reality"), re2 = by("reality2"), hy = by("hy2"), cf = by("cf"), ws = by("cfws"), ssr = by("ss");
    const direct = [], viaCf = [];
    if (re && s.public_ip) {
      const p = JSON.parse(re.params);
      if (p.pbk && p.sni) direct.push({ t: "reality", name: `${s.name}-直连`, server: s.public_ip, port: re.port, uuid: u.uuid, sni: p.sni, pbk: p.pbk, sid: p.sid });
      const q = re2 && JSON.parse(re2.params);
      if (q?.pbk && q.sni) direct.push({ t: "reality", bak: true, name: `${s.name}-直连备用`, server: s.public_ip, port: re2.port, uuid: u.uuid, sni: q.sni, pbk: q.pbk, sid: q.sid });
    }
    if (hy && s.public_ip) {
      const p = JSON.parse(hy.params);
      if (p.pin) direct.push({ t: "hy2", name: `${s.name}-Hy2`, server: s.public_ip, port: hy.port, uuid: u.uuid, sni: p.sni, pin: p.pin });
    }
    const blocked = s.status === "ip_blocked", unstable = s.status === "unstable" && !cdnDown(s);   // CDN 自己也不通时不把它排前面
    if (s.cf_host && (cf || ws)) {
      // 优先级：服务器手填的 > agent 用国内探针测出的
      let ips = s.custom_ips ? s.custom_ips.split(/\s+/).filter(Boolean) : [];
      if (!ips.length) ips = (await env.DB.prepare("SELECT ip FROM cf_ips WHERE server_id=? ORDER BY rank LIMIT 5").bind(s.id).all()).results.map((x) => x.ip);
      const addrs = [...ips.slice(0, 5).map((ip, i) => [ip, `${s.name}-Cloudflare优选${i + 1}`]), [s.cf_host, `${s.name}-Cloudflare`]];
      for (const [addr, name] of addrs) {
        if (cf) viaCf.push({ t: "xhttp", name, server: addr, port: cf.port, uuid: u.uuid, host: s.cf_host, path: JSON.parse(cf.params).path });
        if (ws) viaCf.push({ t: "ws", name, server: addr, port: ws.port, uuid: u.uuid, host: s.cf_host, path: JSON.parse(ws.params).path });
      }
    }
    // 落地节点：每个落地一个节点（名字就是落地名）。平时走直连 Reality 入口，IP 受限或直连不稳定时改走最快的 Cloudflare 入口；
    // 用派生 UUID，xray 按 UUID 把流量转到对应落地
    // 中转入口：和直连同一套 Reality 参数，只是地址换成中转入口；IP 受限时中转照样能用
    const rels = (await env.DB.prepare("SELECT r.*, v.public_ip AS vip FROM relays r LEFT JOIN servers v ON v.id=r.via_id WHERE r.server_id=? AND r.enabled=1 ORDER BY r.id").bind(s.id).all()).results.filter((r) => relayFor(r, u.id));
    const rn = direct.find((n) => n.t === "reality" && !n.bak);
    const viaRelay = [];
    if (rn) for (const r of rels.filter((x) => !x.sub_url)) { const host = r.via_id ? r.vip : r.host; if (host && r.port) viaRelay.push({ ...rn, name: `${s.name}-${r.name}`, server: host, port: r.port }); }
    // 机场前置：只有 Clash（mihomo）能表达。客户端先连机场节点（provider 里挑最快的），再经 Shadowsocks 到本节点
    const viaChain = [];
    if (ssr && s.public_ip) for (const r of rels.filter((x) => x.sub_url)) {
      const p = JSON.parse(ssr.params);
      viaChain.push({ t: "chain", name: `${s.name}-${r.name}`, server: s.public_ip, port: ssr.port, method: p.method, key: p.key,
        group: `✈️ ${s.name}-${r.name} 前置`, pid: `air${r.id}`, url: r.sub_url, filter: r.filter });
    }
    const lands = (await env.DB.prepare("SELECT * FROM landings WHERE server_id=? AND enabled=1 ORDER BY id").bind(s.id).all()).results.filter((l) => landFor(l, u.id));
    const viaLand = [];
    const safe = viaRelay.length ? [viaRelay[0]] : viaCf.filter((n) => n.server === viaCf[0]?.server);
    const entry = blocked || (unstable && safe.length) ? safe : direct.filter((n) => n.t === "reality" && !n.bak);
    for (const l of lands) {
      const id = await landUuid(u, l);
      for (const n of entry) viaLand.push({ ...n, uuid: id, land: l.name, name: l.name });
    }
    if (blocked) head.push(...viaRelay, ...viaChain, ...viaCf, ...viaLand);   // IP 受限：中转 → 机场前置 → CDN
    else if (unstable) { head.push(...viaRelay, ...viaChain, ...viaCf, ...viaLand); tail.push(...direct); }   // 直连不稳定：直连保留，排到最后
    else { head.push(...direct, ...viaRelay, ...viaChain, ...viaLand); tail.push(...viaCf); }  // 正常：直连 → 中转 → 出口代理 → CDN
  }
  return [...head, ...tail];
}

function asLinks(nodes) {
  const out = [];
  for (const n of nodes) {
    const nm = encodeURIComponent(n.name);
    if (n.t === "reality") out.push(`vless://${n.uuid}@${n.server}:${n.port}?${new URLSearchParams({ encryption: "none", flow: "xtls-rprx-vision",
      security: "reality", sni: n.sni, fp: "chrome", pbk: n.pbk, sid: n.sid, type: "tcp" })}#${nm}`);
    else if (n.t === "hy2") out.push(`hysteria2://${n.uuid}@${n.server}:${n.port}?${new URLSearchParams({ sni: n.sni, alpn: "h3", insecure: "1", pinSHA256: n.pin })}#${nm}`);
    else if (n.t === "xhttp") out.push(`vless://${n.uuid}@${n.server}:${n.port}?${new URLSearchParams({ encryption: "none", security: "tls", sni: n.host,
      alpn: "h2,http/1.1", fp: "chrome", type: "xhttp", host: n.host, path: n.path, mode: "auto" })}#${nm}`);
  }
  return b64(out.join("\n"));
}

const MIRROR = "https://testingcf.jsdelivr.net/gh";
// 只输出节点列表，给 mihomo 的 proxy-provider 定时拉取
function clashProxies(nodes) {
  const ps = [];
  for (const n of nodes) {
    if (n.t === "reality") ps.push({ name: n.name, type: "vless", server: n.server, port: n.port, uuid: n.uuid, network: "tcp", udp: true, tls: true,
      flow: "xtls-rprx-vision", servername: n.sni, "client-fingerprint": "chrome", "reality-opts": { "public-key": n.pbk, "short-id": n.sid, "support-x25519mlkem768": true } });  // Xray 26.9.8+ 要求 ML-KEM，mihomo 只有 chrome 指纹 + 这个开关才发
    else if (n.t === "hy2") ps.push({ name: n.name, type: "hysteria2", server: n.server, port: n.port, password: n.uuid, sni: n.sni, alpn: ["h3"],
      "skip-cert-verify": true, fingerprint: n.pin.replace(/:/g, "").toLowerCase() });
    else if (n.t === "ws") ps.push({ name: n.name, type: "vless", server: n.server, port: n.port, uuid: n.uuid, udp: true, tls: true,
      servername: n.host, "client-fingerprint": "chrome", network: "ws", "ws-opts": { path: n.path, headers: { Host: n.host } } });
    else if (n.t === "chain") ps.push({ name: n.name, type: "ss", server: n.server, port: n.port, cipher: n.method, password: n.key, udp: true,
      "dialer-proxy": n.group });
  }
  return ps;
}

// 完整 mihomo 配置。节点不直接写在配置里，而是用 proxy-provider 指回订阅地址，
// 由内核每小时自己拉一次：端口、SNI、IP 变了，不用客户端更新订阅、也不用重载配置
const reEsc = (x) => x.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
const landNames = (nodes) => [...new Set(nodes.filter((n) => n.land).map((n) => n.land))];
function asClash(nodes, subUrl) {
  const j = (o) => JSON.stringify(o);  // JSON 是合法的 YAML（流式写法）
  const HC = "https://www.gstatic.com/generate_204";
  const lands = landNames(nodes), normal = nodes.some((n) => !n.land);
  const chains = nodes.filter((n) => n.t === "chain");
  return [
    "# NodePilot 生成，请勿手改（下次更新订阅会覆盖）",
    "mixed-port: 7890", "allow-lan: false", "mode: rule", "log-level: warning", "ipv6: false",
    "unified-delay: true", "tcp-concurrent: true", "geodata-mode: true",
    `geox-url: ${j({ geoip: `${MIRROR}/MetaCubeX/meta-rules-dat@release/geoip.dat`, geosite: `${MIRROR}/MetaCubeX/meta-rules-dat@release/geosite.dat`, mmdb: `${MIRROR}/MetaCubeX/meta-rules-dat@release/country.mmdb` })}`,
    `dns: ${j({ enable: true, ipv6: false, "enhanced-mode": "fake-ip", "fake-ip-range": "198.18.0.1/16",
      "default-nameserver": ["223.5.5.5", "119.29.29.29"],
      nameserver: ["https://dns.alidns.com/dns-query", "https://doh.pub/dns-query"],
      "nameserver-policy": { "geosite:geolocation-!cn": ["https://1.1.1.1/dns-query#🚀 节点选择", "https://8.8.8.8/dns-query#🚀 节点选择"] } })}`,
    "proxy-providers:",
    "  NodePilot: " + j({ type: "http", url: subUrl + "?format=clash-proxies", interval: 3600, path: "./proxy_providers/nodepilot.yaml",
      "health-check": { enable: true, url: "https://www.gstatic.com/generate_204", interval: 300 } }),
    // 机场订阅：客户端自己拉，按名字筛选；机场换节点不用改这里
    ...chains.map((c) => `  ${c.pid}: ` + j({ type: "http", url: c.url, interval: 3600, path: `./proxy_providers/${c.pid}.yaml`,
      ...(c.filter ? { filter: "(?i)" + c.filter } : {}), "health-check": { enable: true, url: HC, interval: 600 } })),
    "proxy-groups:",
    "  - " + j({ name: "🚀 节点选择", type: "select", proxies: [...(normal ? ["♻️ 自动选择"] : []), "DIRECT"], use: ["NodePilot"] }),
    ...(normal ? ["  - " + j({ name: "♻️ 自动选择", type: "url-test", url: HC, interval: 300, tolerance: 50, use: ["NodePilot"], ...(lands.length ? { "exclude-filter": "^(" + lands.map(reEsc).join("|") + ")$" } : {}) })] : []),
    // 链式节点的前置：机场里最快的节点（不放进节点选择，免得流量直接从机场出去）
    ...chains.map((c) => "  - " + j({ name: c.group, type: "url-test", url: HC, interval: 600, tolerance: 50, use: [c.pid] })),
    "rules:",
    "  - GEOIP,private,DIRECT,no-resolve",
    "  - GEOSITE,cn,DIRECT",
    "  - GEOIP,cn,DIRECT",
    "  - MATCH,🚀 节点选择",
    "",
  ].join("\n");
}

function asSingbox(nodes) {
  const obs = [];
  for (const n of nodes) {
    if (n.t === "reality") obs.push({ type: "vless", tag: n.name, server: n.server, server_port: n.port, uuid: n.uuid, flow: "xtls-rprx-vision",
      tls: { enabled: true, server_name: n.sni, utls: { enabled: true, fingerprint: "chrome" }, reality: { enabled: true, public_key: n.pbk, short_id: n.sid } } });
    else if (n.t === "hy2") obs.push({ type: "hysteria2", tag: n.name, server: n.server, server_port: n.port, password: n.uuid,
      tls: { enabled: true, server_name: n.sni, alpn: ["h3"], insecure: true } });
    else if (n.t === "ws") obs.push({ type: "vless", tag: n.name, server: n.server, server_port: n.port, uuid: n.uuid,
      tls: { enabled: true, server_name: n.host, utls: { enabled: true, fingerprint: "chrome" } },
      transport: { type: "ws", path: n.path, headers: { Host: n.host } } });
  }
  const tags = obs.map((o) => o.tag);
  const isLand = new Set(nodes.filter((n) => n.land).map((n) => n.name));
  const normalTags = tags.filter((t) => !isLand.has(t));
  const mainOut = [...(normalTags.length ? ["♻️ 自动选择"] : []), ...tags, "direct"];
  const cfg = {
    log: { level: "warn" },
    dns: {
      servers: [
        { type: "https", tag: "remote", server: "1.1.1.1", detour: "🚀 节点选择" },
        { type: "https", tag: "local", server: "223.5.5.5" },
      ],
      rules: [{ rule_set: "geosite-cn", server: "local" }],
      final: "remote", strategy: "ipv4_only",
    },
    inbounds: [
      { type: "tun", tag: "tun-in", address: ["172.19.0.1/30"], auto_route: true, strict_route: true },
      { type: "mixed", tag: "mixed-in", listen: "127.0.0.1", listen_port: 2080 },
    ],
    outbounds: [
      { type: "selector", tag: "🚀 节点选择", outbounds: mainOut, default: mainOut[0] },
      ...(normalTags.length ? [{ type: "urltest", tag: "♻️ 自动选择", outbounds: normalTags, url: "https://www.gstatic.com/generate_204", interval: "5m", tolerance: 50 }] : []),
      ...obs,
      { type: "direct", tag: "direct" },
    ],
    route: {
      rules: [
        { action: "sniff" },
        { protocol: "dns", action: "hijack-dns" },
        { ip_is_private: true, outbound: "direct" },
        { rule_set: ["geosite-cn", "geoip-cn"], outbound: "direct" },
      ],
      rule_set: [
        { type: "remote", tag: "geosite-cn", format: "binary", url: `${MIRROR}/SagerNet/sing-geosite@rule-set/geosite-cn.srs`, download_detour: "direct" },
        { type: "remote", tag: "geoip-cn", format: "binary", url: `${MIRROR}/SagerNet/sing-geoip@rule-set/geoip-cn.srs`, download_detour: "direct" },
      ],
      final: "🚀 节点选择", auto_detect_interface: true, default_domain_resolver: "local",
    },
  };
  return JSON.stringify(cfg, null, 1);
}

function subFormat(req, url) {
  const f = (url.searchParams.get("format") || "").toLowerCase();
  if (f === "clash-proxies") return f;
  if (["clash", "mihomo", "singbox", "sing-box", "v2ray", "base64"].includes(f)) return f === "mihomo" ? "clash" : f === "sing-box" ? "singbox" : f === "base64" ? "v2ray" : f;
  const ua = req.headers.get("user-agent") || "";
  if (/clash|mihomo|stash|meta/i.test(ua)) return "clash";
  if (/sing-box|\bsf[aimt]\b|hiddify|karing/i.test(ua)) return "singbox";
  return "v2ray";
}

/* 订阅更新记录：users.sub_info = {客户端名: {at, keys}}。
   keys = 这次订阅里每条线路的关键参数（地址、端口、密钥）的指纹；和现在的对不上，说明这个客户端还在用旧线路。
   只看已有线路有没有变或被删：新加的线路、CDN 优选 IP 变化不影响已有节点，不算 */
function subKeys(u, servers, routes, lands, rels) {
  const h = (...a) => { let x = 5381; for (const c of a.join("|")) x = (x * 33 ^ c.charCodeAt(0)) >>> 0; return x.toString(36); };
  const out = {};
  for (const s of servers) {
    if (!userOn(u, s.id)) continue;
    const rs = routes.filter((r) => r.server_id === s.id && r.enabled);
    for (const r of rs) {
      const p = typeof r.params === "string" ? JSON.parse(r.params) : r.params;
      if (r.kind === "reality" && p.pbk) out[`${s.id}:r`] = h(s.public_ip, r.port, p.pbk, p.sid, p.sni);
      if (r.kind === "reality2" && p.pbk && rs.some((x) => x.kind === "reality")) out[`${s.id}:r2`] = h(s.public_ip, r.port, p.pbk, p.sid, p.sni);
      if (r.kind === "hy2" && p.pin) out[`${s.id}:h`] = h(s.public_ip, r.port, p.pin, p.sni);
      if ((r.kind === "cf" || r.kind === "cfws") && s.cf_host) out[`${s.id}:${r.kind}`] = h(s.cf_host, r.port, p.path);
    }
    if (rs.some((r) => r.kind === "reality")) for (const r of rels.filter((x) => x.server_id === s.id && x.enabled && !x.sub_url && relayFor(x, u.id)))
      out[`t${r.id}`] = h(r.via_id ? servers.find((v) => v.id === r.via_id)?.public_ip : r.host, r.port);
    for (const l of lands.filter((x) => x.server_id === s.id && x.enabled && landFor(x, u.id))) out[`l${l.id}`] = h(l.salt);
  }
  return out;
}
function subStatus(u, cur) {
  const list = Object.entries(JSON.parse(u.sub_info || "{}"))
    .map(([app, x]) => ({ app, at: x.at, stale: Object.keys(x.keys || {}).some((k) => cur[k] !== x.keys[k]) }));
  return list.sort((a, b) => b.at - a.at);
}
// 从 User-Agent 认客户端；浏览器打开、聊天软件抓链接预览不算更新订阅
function subApp(ua) {
  if (/bot|preview|whatsapp|facebook|slack|curl|wget|python/i.test(ua)) return "";
  const known = [[/clash-?verge/i, "Clash Verge"], [/flclash/i, "FlClash"], [/shadowrocket/i, "Shadowrocket"], [/v2rayng/i, "v2rayNG"], [/v2rayn/i, "v2rayN"],
    [/hiddify/i, "Hiddify"], [/karing/i, "Karing"], [/stash/i, "Stash"], [/sing-box|\bsf[aimt]\b/i, "sing-box"], [/clash|mihomo/i, "Clash"]].find(([re]) => re.test(ua));
  if (known) return known[1];
  if (/mozilla/i.test(ua)) return "";
  return ua.split(/[\/\s(]/)[0].replace(/[^\w.+-]/g, "").slice(0, 24) || "其他客户端";
}
async function logSub(env, u, ua) {
  const app = subApp(ua);
  if (!app || u.blocked) return;
  const [sv, ro, la, re] = (await env.DB.batch(["SELECT id, public_ip, cf_host FROM servers WHERE status!='new'", "SELECT * FROM routes", "SELECT * FROM landings", "SELECT * FROM relays"]
    .map((x) => env.DB.prepare(x)))).map((x) => x.results);
  const info = JSON.parse(u.sub_info || "{}"), keys = subKeys(u, sv, ro, la, re), old = info[app];
  if (old && now() - old.at < 600e3 && JSON.stringify(old.keys) === JSON.stringify(keys)) return;   // 有的客户端更新很勤，10 分钟内没变化不重复写
  info[app] = { at: now(), keys };
  const keep = Object.entries(info).filter(([, x]) => now() - x.at < 60 * 864e5).sort((a, b) => b[1].at - a[1].at).slice(0, 5);
  await env.DB.prepare("UPDATE users SET sub_info=? WHERE id=?").bind(JSON.stringify(Object.fromEntries(keep)), u.id).run();
}

// 用浏览器打开订阅链接：显示用量、到期和一键导入，不返回节点配置。不显示用户名（那是管理员自己的备注）。
// 配色、客户端图标和导入方式直接取自面板页面，只维护一份
const pick = (re) => (UI.match(re) || [""])[0];
const isBrowser = (req, url) => !url.searchParams.has("format") && /text\/html/.test(req.headers.get("accept") || "") && /mozilla/i.test(req.headers.get("user-agent") || "") && subApp(req.headers.get("user-agent")) === "";
async function subPage(env, token) {
  const u = await env.DB.prepare("SELECT up, down, quota, expire_at, blocked, reset_day FROM users WHERE sub_token=? AND enabled=1").bind(token).first();
  const d = u && { used: u.up + u.down, quota: u.quota, expire: u.expire_at, blocked: u.blocked, reset: u.reset_day, now: now() };
  const theme = pick(/:root\{[\s\S]*?\n\}/) + pick(/@media \(prefers-color-scheme:dark\)\{:root[\s\S]*?\n\}\}/);
  const clients = pick(/const CLIENT_ICON = \{[\s\S]*?\n\};/) + "\nconst enc = encodeURIComponent;\n" + pick(/const CLIENTS = \[[\s\S]*?\n\];/);
  const html = SUB_PAGE.replace("/*__THEME__*/", () => theme).replace("/*__CLIENTS__*/", () => clients).replace("__DATA__", () => JSON.stringify(d).replace(/</g, "\\u003c"));
  return new Response(html, { status: u ? 200 : 404, headers: {
    "content-type": "text/html; charset=utf-8", "cache-control": "no-store", "referrer-policy": "no-referrer", "x-robots-tag": "noindex", "x-frame-options": "DENY", "x-content-type-options": "nosniff",
    "content-security-policy": "default-src 'none'; script-src 'unsafe-inline' https://cdnjs.cloudflare.com; style-src 'unsafe-inline'; img-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
  } });
}

async function subscription(env, token, fmt, subUrl, ua = "") {
  const u = await env.DB.prepare("SELECT * FROM users WHERE sub_token=? AND enabled=1").bind(token).first();
  if (!u) return null;
  const info = `upload=${u.up}; download=${u.down}; total=${u.quota}; expire=${Math.floor(u.expire_at / 1000)}`;
  const nodes = u.blocked ? [] : await nodeList(env, u);
  await logSub(env, u, ua).catch((e) => console.log("订阅记录失败", e.message));
  if (fmt === "clash") return { body: asClash(nodes, subUrl), info, type: "text/yaml; charset=utf-8", file: "NodePilot.yaml" };
  if (fmt === "clash-proxies") {
    const ps = clashProxies(nodes);
    return { body: ps.length ? "proxies:\n" + ps.map((p) => "  - " + JSON.stringify(p)).join("\n") + "\n" : "proxies: []\n", info, type: "text/yaml; charset=utf-8" };
  }
  if (fmt === "singbox") return { body: asSingbox(nodes), info, type: "application/json; charset=utf-8", file: "NodePilot.json" };
  return { body: asLinks(nodes), info, type: "text/plain; charset=utf-8" };
}

/* ---------------- 入口 ---------------- */
export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    const p = url.pathname;
    try {
      if (p === "/" && req.method === "GET") {
        return new Response(UI, { headers: {
          "content-type": "text/html; charset=utf-8", "cache-control": "no-cache", "x-frame-options": "DENY",
          "referrer-policy": "no-referrer", "x-content-type-options": "nosniff",
          "content-security-policy": "default-src 'self'; script-src 'self' 'unsafe-inline' https://cdnjs.cloudflare.com; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'",
        } });
      }
      await ensureSchema(env);
      if (p === "/api/setup" && (req.method === "GET" || req.method === "POST")) return setup(req, env);
      if (p === "/agent.py") return new Response(AGENT, { headers: { "content-type": "text/plain; charset=utf-8", "cache-control": "no-cache" } });
      if (p === "/install.sh") return new Response(INSTALL.replaceAll("__PANEL__", url.origin), { headers: { "content-type": "text/plain; charset=utf-8", "cache-control": "no-cache" } });

      let r;
      if ((r = p.match(/^\/s\/([A-Za-z0-9]{16,64})$/))) {
        if (req.method === "GET" && isBrowser(req, url)) return subPage(env, r[1]);
        const sub = await subscription(env, r[1], subFormat(req, url), url.origin + url.pathname, req.headers.get("user-agent") || "");
        if (sub == null) return new Response("Not Found", { status: 404 });
        const hd = { "content-type": sub.type, "cache-control": "no-store", "profile-update-interval": "6", "subscription-userinfo": sub.info };
        if (sub.file) hd["content-disposition"] = `attachment; filename*=UTF-8''${encodeURIComponent(sub.file)}`;
        return new Response(sub.body, { headers: hd });
      }

      if (p.startsWith("/api/agent/")) {
        if (req.method !== "POST") return bad("method", 405);
        const s = await agentAuth(req, env);
        if (!s) return bad("unauthorized", 401);
        if (p === "/api/agent/hello") return agentHello(req, env, s);
        if (p === "/api/agent/check") return agentCheck(req, env, s);
        if (p === "/api/agent/cfips") return agentCfIps(req, env, s);
        if (p === "/api/agent/traffic") return agentTraffic(req, env, s);
        if (p === "/api/agent/wait") return agentWait(env, s);
        if (p === "/api/agent/diag") {
          const b = await req.json().catch(() => ({}));
          const cut = (x, n) => String(x || "").slice(-n);
          await setSetting(env, `diag:${s.id}`, JSON.stringify({ at: now(), xray: cut(b.xray, 30000), agent: cut(b.agent, 30000), config: cut(b.config, 40000) }));
          return json({ ok: true });
        }
        return bad("not found", 404);
      }

      if (p === "/api/status" && req.method === "GET") return publicStatus(req, env);
      if (p === "/api/login" && req.method === "POST") return login(req, env);
      if (p === "/api/logout" && req.method === "POST")
        return json({ ok: true }, 200, { "set-cookie": "np_s=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0" });
      if (p.startsWith("/api/")) {
        if (!(await sessionOk(req, env))) return bad("请先登录", 401);
        return admin(req, env, url);
      }
      return new Response("Not Found", { status: 404 });
    } catch (e) {
      return bad("面板出错：" + (e.message || e), 500);
    }
  },

  async scheduled(_ev, env, ctx) {
    ctx.waitUntil(ensureSchema(env).then(() => cron(env)));
  },
};
