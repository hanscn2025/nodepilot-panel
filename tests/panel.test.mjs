// 面板集成测试：起一个真实的本地面板（wrangler dev + 空 D1），像浏览器和 agent 一样调接口。
// 运行：node --test tests/   （需要 wrangler：默认用 npx wrangler，可用 WRANGLER 环境变量指定路径）
import { test, before, after } from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import zlib from "node:zlib";
import http from "node:http";
import { fileURLToPath } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const AGENT_VER = fs.readFileSync(path.join(ROOT, "agent", "agent.py"), "utf8").match(/^VERSION = "([\d.]+)"/m)[1];   // 当前最新 agent
const PORT = 18900 + Math.floor(Math.random() * 90);
const BASE = `http://127.0.0.1:${PORT}`;
let dir, proc, cookie = "", tg;
const tgGot = [];   // 假 Telegram 收到的请求

// ---------- 小工具 ----------
async function call(method, p, body, { auth = true, agent, headers = {} } = {}) {
  const h = { ...headers };
  if (body !== undefined) h["content-type"] = "application/json";
  if (auth) { h.cookie = cookie; h["x-np"] = "1"; }
  if (agent) h.authorization = "Bearer " + agent;
  const r = await fetch(BASE + p, { method, headers: h, body: body === undefined ? undefined : JSON.stringify(body) });
  const sc = r.headers.get("set-cookie");
  if (sc && sc.startsWith("np_s=")) cookie = sc.split(";")[0];
  const text = await r.text();
  let data; try { data = JSON.parse(text); } catch { data = text; }
  return { status: r.status, data, headers: r.headers };
}
const api = (m, p, b) => call(m, p, b);
const state = async () => (await api("GET", "/api/state")).data;
const sub = async (token, fmt, ua) => (await call("GET", `/s/${token}${fmt ? "?format=" + fmt : ""}`, undefined, { auth: false, headers: ua ? { "user-agent": ua } : {} }));
const links = (b64) => Buffer.from(b64, "base64").toString().split("\n").filter(Boolean);
const names = (b64) => links(b64).map((l) => decodeURIComponent(l.split("#")[1] || ""));
const proxies = (yaml) => yaml.split("\n").filter((l) => l.startsWith("  - {")).map((l) => JSON.parse(l.slice(4)));
async function hello(token, extra = {}) {
  return (await call("POST", "/api/agent/hello", { agent_version: AGENT_VER, xray_version: "26.11.9", xray_running: true, public_ip: "203.0.113.10",
    applied_version: 0, busy_ports: [], keys: {}, ...extra }, { auth: false, agent: token })).data;
}

before(async () => {
  tg = http.createServer((q, s) => { const b = []; q.on("data", (d) => b.push(d)); q.on("end", () => { tgGot.push({ url: q.url, body: Buffer.concat(b).toString() }); s.setHeader("content-type", "application/json"); s.end('{"ok":true,"result":[]}'); }); });
  await new Promise((r) => tg.listen(0, "127.0.0.1", r));
  dir = fs.mkdtempSync(path.join(os.tmpdir(), "np-test-"));
  // 单独的配置：没有 .dev.vars（不预设密码），D1 用空的本地库
  fs.writeFileSync(path.join(dir, "wrangler.toml"), `name = "nodepilot-test"
main = "${path.join(ROOT, "worker/src/index.js")}"
compatibility_date = "2026-11-01"
rules = [{ type = "Text", globs = ["**/*.html", "**/*.py", "**/*.sh", "**/*.sql"], fallthrough = true }]
[[d1_databases]]
binding = "DB"
database_name = "nodepilot-test"
`);
  const [cmd, ...pre] = process.env.WRANGLER ? [process.env.WRANGLER] : ["npx", "--yes", "wrangler"];
  proc = spawn(cmd, [...pre, "dev", "-c", path.join(dir, "wrangler.toml"), "--port", String(PORT), "--ip", "127.0.0.1",
    "--persist-to", path.join(dir, "state"), "--log-level", "error", "--test-scheduled", "--var", `TG_API:http://127.0.0.1:${tg.address().port}`], { stdio: ["ignore", "pipe", "pipe"], env: { ...process.env, NO_COLOR: "1" } });
  let out = ""; proc.stdout.on("data", (d) => (out += d)); proc.stderr.on("data", (d) => (out += d));
  for (let i = 0; i < 120; i++) {
    try { if ((await fetch(BASE + "/api/setup")).ok) return; } catch {}
    await new Promise((r) => setTimeout(r, 500));
  }
  throw new Error("wrangler dev 没起来：\n" + out.slice(-2000));
});
after(() => { tg?.close(); tg?.closeAllConnections(); proc?.kill(); fs.rmSync(dir, { recursive: true, force: true }); });

// ---------- 测试（按顺序，共用一个库） ----------
let srvToken, srvId, user, user2;

test("首次设置：没有密码时要求设置，设置后不能再设", async () => {
  assert.deepEqual((await call("GET", "/api/setup", undefined, { auth: false })).data, { need: true });
  assert.equal((await call("POST", "/api/setup", { password: "short" }, { auth: false })).status, 400);
  const r = await call("POST", "/api/setup", { password: "test-password-123" }, { auth: false });
  assert.equal(r.status, 200);
  assert.deepEqual((await call("GET", "/api/setup", undefined, { auth: false })).data, { need: false });
  assert.equal((await call("POST", "/api/setup", { password: "another-password" }, { auth: false })).status, 403);
});

test("登录和接口保护", async () => {
  const saved = cookie; cookie = "";
  assert.equal((await api("GET", "/api/state")).status, 401);
  assert.equal((await call("POST", "/api/login", { password: "wrong-password" }, { auth: false })).status, 401);
  assert.equal((await call("POST", "/api/login", { password: "test-password-123" }, { auth: false })).status, 200);
  assert.ok(cookie && cookie !== saved);
  assert.equal((await call("POST", "/api/users", { name: "x" }, { auth: false, headers: { cookie } })).status, 400, "没有 x-np 头的写操作要拒绝");
});

test("添加节点 + agent 首次心跳：自动建好全部线路，配置下发", async () => {
  const r = await api("POST", "/api/servers", { name: "洛杉矶", cf_host: "n1.example.com" });
  srvId = r.data.id; srvToken = r.data.token;
  assert.equal((await call("POST", "/api/agent/hello", {}, { auth: false, agent: "wrong-token-wrong-token" })).status, 401);
  const h = await hello(srvToken);
  assert.ok(h.config, "首次心跳要拿到配置");
  const kinds = (await state()).servers[0].routes.map((x) => x.kind).sort();
  assert.deepEqual(kinds, ["cf", "cfws", "hy2", "reality", "reality2", "ss"]);
  assert.deepEqual(h.config.routes.map((x) => x.kind).sort(), ["cf", "cfws", "reality"], "hy2 和 ss 默认关闭，不下发");
  const s = (await state()).servers[0];
  assert.equal(s.status, "ok");
  assert.equal(s.public_ip, "203.0.113.10");
});

test("agent 上报 Reality 公钥后，订阅能生成节点", async () => {
  const s = (await state()).servers[0];
  const re = s.routes.find((x) => x.kind === "reality");
  await hello(srvToken, { applied_version: s.version, keys: { [re.id]: { pbk: "PBKtestPublicKey123", sni: "www.microsoft.com" } } });
  await api("POST", "/api/users", { name: "张三" });
  await api("POST", "/api/users", { name: "李四" });
  [user, user2] = (await state()).users;
  await call("POST", "/api/agent/cfips", { list: [{ ip: "104.16.1.1", ms: 150 }, { ip: "104.16.1.2", ms: 160 }, { ip: "8.8.8.8", ms: 1 }] }, { auth: false, agent: srvToken });

  // v2rayN：base64 链接
  const v = await sub(user.sub_token, "v2ray");
  assert.equal(v.status, 200);
  const ls = links(v.data);
  const real = ls.find((l) => l.includes("security=reality"));
  assert.ok(real.startsWith(`vless://${user.uuid}@203.0.113.10:${re.port}?`));
  assert.match(real, /pbk=PBKtestPublicKey123/); assert.match(real, /sni=www\.microsoft\.com/); assert.match(real, /flow=xtls-rprx-vision/);
  const n = names(v.data);
  assert.equal(n[0], "洛杉矶-直连", "直连排第一");
  assert.ok(n.includes("洛杉矶-Cloudflare优选1") && n.includes("洛杉矶-Cloudflare"));
  assert.ok(!ls.some((l) => l.includes("@8.8.8.8:")), "不是 Cloudflare 的 IP 不能进订阅");
  assert.match(v.headers.get("subscription-userinfo"), /upload=0; download=0/);

  // Clash：完整配置用 proxy-provider 指回订阅；节点列表里 Reality 必须带 ML-KEM 开关
  const c = await sub(user.sub_token, null, "clash.meta");
  assert.match(c.data, /proxy-providers:/); assert.match(c.data, /format=clash-proxies/);
  const ps = proxies((await sub(user.sub_token, "clash-proxies")).data);
  const pr = ps.find((x) => x.name === "洛杉矶-直连");
  assert.equal(pr["reality-opts"]["support-x25519mlkem768"], true);
  assert.equal(pr["client-fingerprint"], "chrome");
  assert.ok(ps.some((x) => x.network === "ws"), "Clash 走 WebSocket 版 CDN 线路");

  // sing-box：合法 JSON，有 vless reality 出站
  const sb = (await sub(user.sub_token, null, "sing-box 1.14")).data;   // 已按 JSON 解析
  assert.equal(typeof sb, "object", "sing-box 订阅必须是合法 JSON");
  assert.ok(sb.outbounds.some((o) => o.type === "vless" && o.tls?.reality?.enabled));

  assert.equal((await sub("doesnotexist12345678", "v2ray")).status, 404);
});

test("IP 受限：订阅只给 CDN 线路；连续 2 次正常后恢复直连", async () => {
  const s = (await state()).servers[0], port = s.routes.find((x) => x.kind === "reality").port;
  const check = (cn) => call("POST", "/api/agent/check", { ctrl_ok: 3, ctrl_tot: 3, results: [
    { port: 22, cn_ok: cn, cn_tot: 10, in_ok: 8, in_tot: 8 }, { port, cn_ok: cn, cn_tot: 10, in_ok: 8, in_tot: 8 }] }, { auth: false, agent: srvToken });
  assert.equal((await check(0)).data.verdict, "ip_blocked");
  let n = names((await sub(user.sub_token, "v2ray")).data);
  assert.ok(!n.includes("洛杉矶-直连") && n[0].startsWith("洛杉矶-Cloudflare"), "受限时没有直连，CDN 在前");
  await check(10);
  assert.ok(!names((await sub(user.sub_token, "v2ray")).data).includes("洛杉矶-直连"), "一次正常还不恢复");
  await check(10);
  assert.equal(names((await sub(user.sub_token, "v2ray")).data)[0], "洛杉矶-直连");
});

test("出口代理：SOCKS5 / HTTP 链接、可用用户、改协议", async () => {
  const s = (await state()).servers[0], url = `/api/servers/${s.id}/landings`, lands = async () => (await state()).servers[0].landings;
  const add = (link, user_ids = []) => api("POST", url, { name: "测试出口", link, user_ids });
  const cases = [["socks5://u:p@1.2.3.4:1080", "socks", "u", "p"], ["http://u:p%40x@1.2.3.4:8080", "http", "u", "p@x"], ["http://u:50%off@1.2.3.4:8080", "http", "u", "50%off"],
    ["1.2.3.4:1080:u:p:q", "socks", "u", "p:q"], ["u:p@1.2.3.4:1080", "socks", "u", "p"], ["http://1.2.3.4:3128", "http", "", ""], ["socks5h://u:a@b@1.2.3.4:1080", "socks", "u", "a@b"]];
  for (const [link, proto, user, pass] of cases) {
    assert.equal((await add(link)).status, 200, link);
    const l = (await lands()).at(-1);
    assert.deepEqual([l.proto, l.user, l.pass, l.host], [proto, user, pass, "1.2.3.4"], link);
    await api("DELETE", `/api/landings/${l.id}`);
  }
  for (const link of ["https://u:p@1.2.3.4:443", "ss://abc@1.2.3.4:1", "1.2.3.4", ""]) assert.equal((await add(link)).status, 400, link);

  await add("http://u:p@1.2.3.4:8080", [user.id]);
  const l = (await lands()).at(-1); assert.deepEqual(l.user_ids, [user.id]);
  const h = await hello(srvToken, { applied_version: 0 });
  assert.equal(h.config.lands.at(-1).proto, "http");
  assert.ok(h.config.users.some((u) => u.lid === l.id && u.id === user.id));
  assert.ok(names((await sub(user.sub_token, "v2ray")).data).includes("测试出口"));
  await api("PATCH", `/api/landings/${l.id}`, { name: "测试出口", user_ids: [], link: "socks5://u:p@1.2.3.4:8080" });
  const l2 = (await lands()).at(-1); assert.deepEqual([l2.proto, l2.user_ids], ["socks", []]);
  assert.ok(!names((await sub(user.sub_token, "v2ray")).data).includes("测试出口"));
  await api("DELETE", `/api/landings/${l.id}`);
});

test("更换目标站：旧订阅还能用时，提醒里说明不用马上更新", async () => {
  const s = (await state()).servers[0], re = s.routes.find((x) => x.kind === "reality"), p = re.params;
  const go = async (to, keep) => { await hello(srvToken, { applied_version: s.version, keys: { [re.id]: { pbk: p.pbk, sni: to } }, targets: { last_switch: { from: "x", to, why: "测试", keep } } }); return (await state()).events[0].msg; };
  assert.ok((await go("a.example.com", true)).endsWith("旧订阅 14 天内继续可用"));
  assert.ok((await go(p.sni, false)).endsWith("客户端更新订阅后生效"));
});

test("备用直连端口：默认关；打开后进订阅；哪个端口被封只换哪个；主端口关了它也不生效", async () => {
  const get = async () => (await state()).servers[0], rt = (s, k) => s.routes.find((x) => x.kind === k);
  let s = await get(); const b0 = rt(s, "reality2");
  assert.equal(b0.enabled, 0);
  await api("PATCH", `/api/routes/${b0.id}`, { enabled: true });
  let h = await hello(srvToken, { applied_version: 0 });
  assert.ok(h.config.routes.some((r) => r.kind === "reality2" && r.params.sid));
  const list = async () => names((await sub(user.sub_token, "v2ray")).data);
  assert.ok(!(await list()).includes("洛杉矶-直连备用"), "agent 还没建好（旧版 agent 不认识）就不进订阅");
  await hello(srvToken, { applied_version: h.version, keys: { [b0.id]: { pbk: "PBKtestPublicKey123", sni: "www.microsoft.com" } } });
  assert.deepEqual((await list()).slice(0, 2), ["洛杉矶-直连", "洛杉矶-直连备用"]);
  const link = links((await sub(user.sub_token, "v2ray")).data).find((l) => l.includes(`:${b0.port}?`));
  assert.ok(link.includes("security=reality") && link.includes("pbk=PBKtestPublicKey123"));
  const check = async (main, bak, ssh = 10) => { const s = await get(), x = (port, cn) => ({ port, cn_ok: cn, cn_tcp: cn, cn_tot: 10, in_ok: 8, in_tot: 8 });
    return (await call("POST", "/api/agent/check", { ctrl_ok: 3, ctrl_tot: 3, results: [{ port: 22, cn_ok: ssh, cn_tot: 10, in_ok: 8, in_tot: 8 },
      x(rt(s, "reality").port, main), x(rt(s, "reality2").port, bak)] }, { auth: false, agent: srvToken })).data.verdict; };
  const ports = async () => { const s = await get(); return [rt(s, "reality").port, rt(s, "reality2").port]; };
  let [m, b] = await ports(), m2, b2;
  assert.equal(await check(10, 10), "ok"); assert.deepEqual(await ports(), [m, b]);
  assert.equal(await check(0, 10), "port_blocked"); [m2, b2] = await ports(); assert.notEqual(m2, m); assert.equal(b2, b, "备用端口好好的，不动");
  [m, b] = [m2, b2];
  assert.equal(await check(10, 0), "ok"); [m2, b2] = await ports(); assert.equal(m2, m); assert.notEqual(b2, b);
  [m, b] = [m2, b2];
  await check(0, 0); [m2, b2] = await ports(); assert.notEqual(m2, m); assert.notEqual(b2, b);
  [m, b] = [m2, b2];
  await api("POST", `/api/servers/${s.id}/action`, { action: "rotate" }); [m2, b2] = await ports(); assert.notEqual(m2, m); assert.equal(b2, b, "手动换主端口时备用端口留着给还没更新订阅的人用");
  await api("POST", `/api/servers/${s.id}/action`, { action: "rotate_backup" }); assert.notEqual((await ports())[1], b); assert.equal((await ports())[0], m2);
  await api("PATCH", `/api/routes/${rt(s, "reality").id}`, { enabled: false });
  h = await hello(srvToken, { applied_version: 0 });
  assert.ok(!h.config.routes.some((r) => r.kind.startsWith("reality")));
  assert.ok(!(await list()).some((n) => n.includes("直连")));
  await api("PATCH", `/api/routes/${rt(s, "reality").id}`, { enabled: true });
  await api("PATCH", `/api/routes/${b0.id}`, { enabled: false });
  assert.ok((await list()).includes("洛杉矶-直连") && !(await list()).includes("洛杉矶-直连备用"));
});

test("握手失败：标为直连不稳定，订阅保留直连、CDN 排前面，不换端口；恢复后直连回到最前", async () => {
  const s = (await state()).servers[0], port = s.routes.find((x) => x.kind === "reality").port;
  const check = (ok, tcp) => call("POST", "/api/agent/check", { ctrl_ok: 3, ctrl_tot: 3, results: [
    { port: 22, cn_ok: 0, cn_tot: 10, in_ok: 0, in_tot: 8 }, { port, cn_ok: ok, cn_tcp: tcp, cn_tot: 10, in_ok: 8, in_tot: 8 }] }, { auth: false, agent: srvToken });
  assert.equal((await check(3, 10)).data.verdict, "throttled");
  assert.equal((await state()).servers[0].status, "ok", "第一次握手失败先不切，等复测");
  await check(9, 10);
  assert.equal((await check(3, 10)).data.verdict, "throttled");
  assert.equal((await state()).servers[0].status, "ok", "中间复测正常就重新计");
  await check(3, 10);
  const s2 = (await state()).servers[0];
  assert.equal(s2.status, "unstable");
  assert.ok(s2.alerts.unstable.at, "记下开始时间");
  assert.equal(s2.routes.find((x) => x.kind === "reality").port, port, "回程丢包换端口没用，不换");
  assert.equal(s2.checks[0].detail.find((x) => x.port === port).cn_tcp, 10);
  const un = names((await sub(user.sub_token, "v2ray")).data);
  assert.match(un[0], /Cloudflare/, "CDN 排前面");
  assert.equal(un.at(-1), "洛杉矶-直连", "直连保留在最后");
  await check(9, 10);
  assert.equal((await state()).servers[0].status, "unstable", "一次正常还不恢复");
  await check(9, 10);
  const back = (await state()).servers[0];
  assert.equal(back.status, "ok"); assert.equal(back.alerts.unstable, undefined);
  await check(3, 10); await check(3, 10);
  assert.equal((await state()).servers[0].status, "unstable");
  // 把开始时间改到 25 小时前：再失败一次就提醒，只提醒一次
  const bk = (await api("GET", "/api/backup")).data, row = bk.tables.servers.find((x) => x.id === s.id), al = JSON.parse(row.alerts);
  al.unstable.at -= 25 * 3600 * 1000; row.alerts = JSON.stringify(al);
  assert.equal((await api("POST", "/api/restore", bk)).status, 200);
  await check(3, 10); await check(3, 10);
  assert.equal((await state()).events.filter((e) => e.msg.includes("持续 24 小时不稳定")).length, 1);
  assert.equal((await check(2, 2)).data.verdict, "port_blocked", "连端口都连不上才是端口受限");
  await check(9, 10); await check(9, 10);
  const s3 = (await state()).servers[0];
  assert.equal(s3.status, "ok");
  assert.equal(names((await sub(user.sub_token, "v2ray")).data)[0], "洛杉矶-直连");
});

test("CDN 实测：连续 2 轮失败才告警；CDN 全断时直连不稳定也不把它排前面；换域名后旧结果作废", async () => {
  await api("PATCH", `/api/servers/${srvId}`, { cf_host: "n1.example.com" });
  let at = Date.now();
  const beat = (lines, extra = {}) => hello(srvToken, { cdn: { host: "n1.example.com", at: ++at, dns: "proxied", err: "", lines, ...extra } });
  const good = { ok: true, ms: 120, err: "" }, badL = { ok: false, ms: 0, err: "VPS 拒绝连接，请放行端口 2053" };
  const cnt = async (t) => (await state()).events.filter((e) => e.msg.includes(t)).length;
  await beat({ cf: good, cfws: good });
  assert.equal((await state()).servers[0].cdn_info.fails, 0);
  await beat({ cf: badL, cfws: badL });
  assert.equal(await cnt("CDN 线路不可用"), 0, "一次失败不告警");
  at--; await beat({ cf: badL, cfws: badL });
  assert.equal((await state()).servers[0].cdn_info.fails, 1, "同一次结果重复上报不重复计");
  await beat({ cf: badL, cfws: badL }); await beat({ cf: badL, cfws: badL });
  assert.equal(await cnt("CDN 线路不可用"), 1, "只告警一次");

  const port = (await state()).servers[0].routes.find((x) => x.kind === "reality").port;
  const check = (ok) => call("POST", "/api/agent/check", { ctrl_ok: 3, ctrl_tot: 3, results: [
    { port: 22, cn_ok: 0, cn_tot: 10, in_ok: 0, in_tot: 8 }, { port, cn_ok: ok, cn_tcp: 10, cn_tot: 10, in_ok: 8, in_tot: 8 }] }, { auth: false, agent: srvToken });
  await check(2); await check(2);
  assert.equal((await state()).servers[0].status, "unstable");
  assert.equal(names((await sub(user.sub_token, "v2ray")).data)[0], "洛杉矶-直连", "CDN 不通，直连仍在最前");
  await beat({ cf: good, cfws: badL });
  assert.match(names((await sub(user.sub_token, "v2ray")).data)[0], /Cloudflare/);
  await beat({ cf: good, cfws: good });
  assert.equal(await cnt("CDN 线路已恢复"), 1);
  await check(9); await check(9);

  const v = (await state()).servers[0].version;
  await api("PATCH", `/api/servers/${srvId}`, { cf_host: "n9.example.com" });
  await beat({ cf: good, cfws: good });
  const s = (await state()).servers[0];
  assert.deepEqual(s.cdn_info, {}, "旧域名的结果不收"); assert.equal(s.version, v + 1);
  await api("PATCH", `/api/servers/${srvId}`, { cf_host: "n1.example.com" });
});

test("端口没放行：复测确认后提示一次，放行后自动消失", async () => {
  const get = async () => (await state()).servers[0], port = (await get()).routes.find((x) => x.kind === "reality").port;
  const check = async (inOk, inTot = 8) => (await call("POST", "/api/agent/check", { ctrl_ok: 3, ctrl_tot: 3, results: [
    { port: 22, cn_ok: 0, cn_tot: 10, in_ok: 0, in_tot: 8 }, { port, cn_ok: inOk ? 10 : 0, cn_tcp: inOk ? 10 : 0, cn_tot: 10, in_ok: inOk, in_tot: inTot }] }, { auth: false, agent: srvToken })).data.verdict;
  const evs = async () => (await state()).events.filter((e) => e.msg.startsWith("外网连不上直连端口")).length;
  await hello(srvToken, { applied_version: (await get()).version });
  assert.equal(await check(0, 0), "unknown", "没有海外结果不能下结论");
  assert.equal((await get()).alerts.closed, undefined);
  assert.equal(await check(0), "closed"); assert.equal(await evs(), 0);
  assert.ok((await hello(srvToken, { applied_version: (await get()).version })).actions.includes("check"), "马上复测");
  await check(0); await check(0);
  assert.equal(await evs(), 1, "只提醒一次"); assert.equal((await get()).alerts.closed.n, 3);
  assert.equal((await get()).routes.find((x) => x.kind === "reality").port, port, "不换端口");
  assert.equal(await check(8), "ok");
  assert.equal((await get()).alerts.closed, undefined);
  assert.ok((await state()).events[0].msg.includes("已放行"));
});

test("改过 SSH 端口的 VPS：换了新端口还是不通就判为 IP 受限，不再反复换端口", async () => {
  const get = async () => (await state()).servers[0], port = async () => (await get()).routes.find((x) => x.kind === "reality").port;
  const check = async (cn) => (await call("POST", "/api/agent/check", { ctrl_ok: 3, ctrl_tot: 3, results: [
    { port: 22, cn_ok: 0, cn_tot: 10, in_ok: 0, in_tot: 8 }, { port: await port(), cn_ok: cn, cn_tcp: cn, cn_tot: 10, in_ok: 8, in_tot: 8 }] }, { auth: false, agent: srvToken })).data.verdict;
  const p0 = await port();
  assert.equal(await check(0), "port_blocked"); const p1 = await port(); assert.notEqual(p1, p0);
  assert.ok((await hello(srvToken, { applied_version: (await get()).version })).actions.includes("check"), "马上测新端口");
  assert.equal(await check(0), "ip_blocked"); assert.equal(await check(0), "ip_blocked");
  assert.equal(await port(), p1); assert.equal((await get()).status, "ip_blocked");
  await check(10); await check(10);
  assert.equal((await get()).status, "ok");
});

test("直连测试按运营商保存：电信 / 联通 / 移动分开，非法字段丢弃", async () => {
  const s = (await state()).servers[0], port = s.routes.find((x) => x.kind === "reality").port;
  const isp = { "电信": [4, 4], "联通": [2, 3], "移动": [3, 3], "黑客": [1, 1] };
  await call("POST", "/api/agent/check", { ctrl_ok: 3, ctrl_tot: 3, results: [
    { port: 22, cn_ok: 10, cn_tot: 10, in_ok: 8, in_tot: 8, isp }, { port, cn_ok: 9, cn_tot: 10, in_ok: 8, in_tot: 8, isp }] }, { auth: false, agent: srvToken });
  const d = (await state()).servers[0].checks[0].detail.find((x) => x.port === port);
  assert.deepEqual(d.isp, { "电信": [4, 4], "联通": [2, 3], "移动": [3, 3] });
});

test("加速线路：转发服务固定直连端口；机场订阅只出现在 Clash 里", async () => {
  // 第三方转发
  assert.equal((await api("POST", `/api/servers/${srvId}/relays`, { entry: "bad entry" })).status, 400);
  await api("POST", `/api/servers/${srvId}/relays`, { name: "香港转发", entry: "hk.example.com:30001" });
  const n = names((await sub(user.sub_token, "v2ray")).data);
  assert.ok(n.includes("洛杉矶-香港转发"));
  const relayLink = links((await sub(user.sub_token, "v2ray")).data).find((l) => l.includes("@hk.example.com:30001"));
  assert.match(relayLink, /pbk=PBKtestPublicKey123/, "转发节点沿用落地的 Reality 参数");
  const before = (await state()).servers[0].routes.find((x) => x.kind === "reality").port;
  await api("POST", `/api/servers/${srvId}/action`, { action: "rotate" });   // 手动换端口仍然允许（会提示改转发目标）
  assert.notEqual((await state()).servers[0].routes.find((x) => x.kind === "reality").port, before);

  // 机场订阅：只分给李四；落地自动打开 SS
  const bad = await api("POST", `/api/servers/${srvId}/relays`, { sub_url: "https://example.com/s", filter: "(?=x)" });
  assert.equal(bad.status, 400);
  const r = await api("POST", `/api/servers/${srvId}/relays`, { name: "机场", sub_url: "http://127.0.0.1:9/sub", filter: "香港|HK", all_users: false, user_ids: [user2.id] });
  assert.equal(r.status, 200);
  assert.equal(r.data.info.ok, false, "拉不到订阅也能保存");
  assert.equal((await state()).servers[0].routes.find((x) => x.kind === "ss").enabled, 1);
  assert.ok(!(await sub(user.sub_token, "clash-proxies")).data.includes("dialer-proxy"), "没分给张三");
  const ps = proxies((await sub(user2.sub_token, "clash-proxies")).data);
  const chain = ps.find((x) => x.name === "洛杉矶-机场");
  assert.equal(chain.type, "ss"); assert.equal(chain.cipher, "2022-blake3-aes-128-gcm");
  assert.equal(chain["dialer-proxy"], "✈️ 洛杉矶-机场 前置");
  const full = (await sub(user2.sub_token, null, "clash.meta")).data;
  assert.match(full, /"url":"http:\/\/127\.0\.0\.1:9\/sub"/); assert.match(full, /"filter":"\(\?i\)香港\|HK"/);
  assert.match(full, /✈️ 洛杉矶-机场 前置/);
  assert.ok(!names((await sub(user2.sub_token, "v2ray")).data).includes("洛杉矶-机场"), "v2rayN 表达不了链式，不输出");
  assert.ok(!JSON.stringify((await sub(user2.sub_token, "singbox")).data).includes("洛杉矶-机场"));
});

test("流量上报、限额和到期", async () => {
  await call("POST", "/api/agent/traffic", { items: [{ uid: user.id, up: 1000, down: 5000 }, { uid: 0, up: 7, down: 7 }] }, { auth: false, agent: srvToken });
  let u = (await state()).users.find((x) => x.id === user.id);
  assert.equal(u.up + u.down, 6000);
  assert.equal((await state()).servers[0].up + (await state()).servers[0].down, 6014, "节点流量含无用户的 SS/转发流量");
  await api("PATCH", `/api/users/${user.id}`, { quota_gb: 1 });
  await call("POST", "/api/agent/traffic", { items: [{ uid: user.id, up: 0, down: 2 * 1024 ** 3 }] }, { auth: false, agent: srvToken });
  u = (await state()).users.find((x) => x.id === user.id);
  assert.equal(u.blocked, "quota");
  assert.equal(links((await sub(user.sub_token, "v2ray")).data).length, 0, "流量用完订阅为空");
  const h = await hello(srvToken, { applied_version: 0 });
  assert.ok(!h.config.users.some((x) => x.id === user.id), "用完的用户不再下发给 xray");
  await api("PATCH", `/api/users/${user.id}`, { quota_gb: 0, expire_at: Date.now() - 1000 });
  await call("POST", "/api/agent/traffic", { items: [{ uid: user2.id, up: 1, down: 1 }] }, { auth: false, agent: srvToken });   // 触发状态刷新
  assert.equal((await state()).users.find((x) => x.id === user.id).blocked, "expired");
  await api("PATCH", `/api/users/${user.id}`, { expire_at: 0 });
});

test("agent 自动升级：≥0.14.0 的旧版本会收到升级指令，更旧的不会", async () => {
  const s = (await state()).servers[0];
  let h = await hello(srvToken, { agent_version: "0.14.0", applied_version: s.version });
  assert.ok(h.actions.includes("upgrade"));
  h = await hello(srvToken, { agent_version: "0.14.0", applied_version: s.version });
  assert.ok(!h.actions.includes("upgrade"), "刚下发过，不重复");
  // 升级后还是旧版：10 分钟后重试，3 次后改为 6 小时一次；活动只记一次
  const back = async (min) => { const bk = (await api("GET", "/api/backup")).data; bk.tables.servers.find((x) => x.id === s.id).upgrade_at = Date.now() - min * 60e3;
    assert.equal((await api("POST", "/api/restore", bk)).status, 200); return (await hello(srvToken, { agent_version: "0.14.0", applied_version: s.version })).actions.includes("upgrade"); };
  assert.equal(await back(9), false); assert.equal(await back(11), true); assert.equal(await back(11), true);
  assert.equal(await back(11), false, "试过 3 次"); assert.equal(await back(361), true);
  assert.equal((await state()).events.filter((e) => e.msg.startsWith("Agent 自动升级：0.14.0")).length, 1);
  await hello(srvToken, { applied_version: s.version });
  assert.equal((await state()).servers[0].alerts.upg, undefined, "升级成功后清掉计数");
  assert.ok((await hello(srvToken, { agent_version: "0.14.0", applied_version: s.version })).actions.includes("upgrade"), "刚升过级又出新版，也要马上升");
  await hello(srvToken, { applied_version: s.version });
  assert.match((await api("POST", `/api/servers/${s.id}/action`, { action: "upgrade" })).data.error, /已经是最新/, "已是最新版不重复升级");
  const r = await api("POST", "/api/servers", { name: "老节点" });
  h = await hello(r.data.token, { agent_version: "0.13.0" });
  assert.ok(!h.actions.includes("upgrade"));
  assert.equal((await api("POST", `/api/servers/${r.data.id}/action`, { action: "upgrade" })).status, 400, "太旧的要手动升级");
  await api("DELETE", `/api/servers/${r.data.id}`);
});

test("Globalping：令牌随心跳下发，额度状态显示在节点上", async () => {
  const s = (await state()).servers[0];
  let h = await hello(srvToken, { applied_version: s.version });
  assert.equal(h.gp_token, "", "没设置时下发空");
  const low = Math.floor(Date.now() / 1000);
  await hello(srvToken, { applied_version: s.version, gp: { auth: false, bad: true, low_at: low } });
  const g = (await state()).servers[0].gp_info;
  assert.deepEqual(g, { auth: false, bad: true, low_at: low });
  assert.equal((await api("POST", "/api/settings/globalping", { token: "" })).status, 400);
  assert.equal((await api("POST", "/api/settings/globalping", { clear: true })).status, 200);
});

test("概览和详情页的数据：新建用户返回编号，流量趋势按天汇总", async () => {
  const r = await api("POST", "/api/users", { name: "趋势测试" });
  assert.ok(r.data.id > 0, "新建用户后要能直接进入详情页");
  const st = await state();
  assert.ok(Array.isArray(st.trend));
  const s = st.servers[0];
  assert.equal(typeof s.days, "object");
  assert.ok(s.month >= 0 && s.month_users >= 0);
  assert.ok(st.users.every((u) => typeof u.week === "number"));
  const today = st.trend.at(-1);
  if (today) assert.equal(today.bytes, Object.values(st.servers).reduce((a, x) => a + (x.days[today.day] || 0), 0), "总趋势等于各节点之和");
  await api("DELETE", `/api/users/${r.data.id}`);
});

test("发版检查：面板版本号和更新日志第一条一致，状态里带更新日志", async () => {
  const src = fs.readFileSync(path.join(ROOT, "worker", "src", "index.js"), "utf8");
  const ver = src.match(/PANEL_VERSION = "([\d.]+)"/)[1];
  const st = await state();
  assert.equal(st.ver.panel, ver);
  assert.equal(st.ver.changelog[0].v, ver, "发版时 changelog.js 要先写这个版本的更新内容");
  assert.ok(st.ver.changelog[0].notes.length > 0);
  assert.equal((await api("POST", `/api/servers/${srvId}/action`, { action: "upgrade_xray" })).status, 200);
  const h = await hello(srvToken, { applied_version: st.servers[0].version });
  assert.ok(h.actions.includes("upgrade_xray"), "升级内核指令随心跳下发给 Agent");
  assert.equal((await api("POST", `/api/servers/${srvId}/action`, { action: "xray_switch", version: "25;rm -rf /" })).status, 400, "版本号要校验");
  assert.equal((await api("POST", `/api/servers/${srvId}/action`, { action: "xray_switch", version: "v25.3.6" })).status, 200);
  assert.match((await state()).ver.xray, /^\d+\.\d+\.\d+$/, "面板从 agent.py 读到推荐内核版本");
  const h2 = await hello(srvToken, { applied_version: st.servers[0].version, xray_version: "25.3.6" });
  assert.ok(h2.actions.includes("xray:25.3.6"), "切换指令随心跳下发");
  assert.equal((await api("POST", `/api/servers/${srvId}/action`, { action: "restart_xray" })).status, 200);
  assert.ok((await hello(srvToken, { applied_version: st.servers[0].version, xray_version: "25.3.6" })).actions.includes("restart_xray"), "重启指令随心跳下发");
  assert.ok((await state()).events.some((e) => e.msg.includes("Xray 内核已切换：26.11.9 → 25.3.6")), "上报的内核版本变了要记一条活动");
  // 停止 / 启动：只保留最后一次内核操作；手动停止不算故障
  await api("POST", `/api/servers/${srvId}/action`, { action: "stop_xray" });
  const h3 = await hello(srvToken, { applied_version: st.servers[0].version, xray_version: "25.3.6" });
  assert.ok(h3.actions.includes("stop_xray") && !h3.actions.some((x) => x.startsWith("xray:") || x === "restart_xray"), "新的内核操作覆盖旧的");
  const evN = (await state()).events.length;
  await hello(srvToken, { applied_version: st.servers[0].version, xray_version: "25.3.6", xray_running: false, xray_stopped: true });
  const st2 = await state();
  assert.equal(st2.servers[0].xray_stopped, 1);
  assert.ok(!st2.events.slice(0, st2.events.length - evN + 1).some((e) => e.msg.includes("Xray 没在运行")), "手动停止不告警");
  await hello(srvToken, { applied_version: st.servers[0].version, xray_version: "25.3.6", xray_running: true, xray_stopped: false });
});

test("长轮询和日志：有新指令时 wait 立刻返回；节点上传的日志可以读到，且不进备份", async () => {
  const t0 = Date.now();
  const p = call("POST", "/api/agent/wait", {}, { auth: false, agent: srvToken });
  await new Promise((ok) => setTimeout(ok, 500));
  assert.equal((await api("POST", `/api/servers/${srvId}/action`, { action: "diag" })).status, 200);
  const w = await p;
  assert.equal(w.data.wake, true);
  assert.ok(Date.now() - t0 < 8000, "下指令后几秒内唤醒 agent，不用等心跳");
  await call("POST", "/api/agent/diag", { xray: "xray-log-line", agent: "agent-log-line", config: "{\"log\":{}}" }, { auth: false, agent: srvToken });
  const d = (await api("GET", `/api/servers/${srvId}/diag`)).data;
  assert.equal(d.xray, "xray-log-line");
  assert.ok(d.at > 0);
  const bk = (await api("GET", "/api/backup")).data;
  assert.ok(!JSON.stringify(bk).includes("xray-log-line"), "日志不进备份");
  await hello(srvToken, { applied_version: (await state()).servers[0].version });   // 清掉 diag 指令
});

test("服务器资源：随心跳保存，状态里能读到", async () => {
  const v = (await state()).servers[0].version;
  await hello(srvToken, { applied_version: v, metrics: { static: { cores: 2, mem_total: 2e9 }, hist: [[1, 3.2, 40, 5, 46, 1000, 200, 18, 1], [2, 4.1, 41, 5, 46, 3000, 400, 20, 2]] } });
  const m = (await state()).servers[0].metrics;
  assert.equal(m.static.cores, 2);
  assert.deepEqual(m.hist[1], [2, 4.1, 41, 5, 46, 3000, 400, 20, 2]);
  await hello(srvToken, { applied_version: v });
  assert.equal((await state()).servers[0].metrics.hist.length, 2, "老 agent 不带资源数据时保留上一次的");
});

test("只读状态接口：要密钥，只给状态，不含敏感信息；重新生成和停用后旧密钥失效；不进备份", async () => {
  const get = (key) => call("GET", "/api/status", undefined, { auth: false, agent: key });
  assert.equal((await get()).status, 401, "没启用时不能读");
  assert.equal((await call("POST", "/api/settings/status-key", {}, { auth: false })).status, 401, "没登录不能生成");
  const { key } = (await api("POST", "/api/settings/status-key", {})).data;
  assert.equal((await get()).status, 401);
  assert.equal((await get("nps_wrong")).status, 401);
  assert.equal((await get(srvToken)).status, 401, "节点令牌不能当状态密钥");
  const st = await state();
  await hello(srvToken, { applied_version: st.servers[0].version, metrics: { static: { uptime: 99, cores: 2, load: [0.1, 0.2, 0.3], mem_total: 2000, tcp: 7, model: "x" }, hist: [[1, 3.5, 40, 5, 20, 1000, 500, 18, 1]] } });
  const r = await get(key);
  assert.equal(r.status, 200);
  const n = r.data.nodes[0];
  assert.deepEqual(Object.keys(n).sort(), ["cpu", "disk", "hist", "id", "info", "last_seen", "mem", "name", "online", "rx", "tx", "uptime"]);
  assert.deepEqual([n.name, n.online, n.cpu, n.mem, n.disk, n.rx, n.tx, n.uptime], [st.servers[0].name, true, 3.5, 40, 20, 1000, 500, 99]);
  assert.deepEqual(n.hist, [[1, 3.5, 40, 1000, 500, 5, 20, 18, 1]]);
  assert.deepEqual(n.info, { cores: 2, model: "x", load: [0.1, 0.2, 0.3], mem_used: 0, mem_total: 2000, disk_used: 0, disk_total: 0, swap_used: 0, swap_total: 0, tcp: 7, udp: 0 });
  assert.ok(!JSON.stringify(r.data).includes(st.servers[0].public_ip), "不含 IP");
  assert.equal((await call("GET", "/api/state", undefined, { auth: false, agent: key })).status, 401, "状态密钥不能读别的接口");
  const s2 = await state();
  assert.equal(s2.statusKey, true);
  assert.ok(!JSON.stringify(s2).includes(key));
  assert.ok(!(await api("GET", "/api/backup")).data.tables.settings.some((x) => x.k === "status_key"));
  const key2 = (await api("POST", "/api/settings/status-key", {})).data.key;
  assert.equal((await get(key)).status, 401);
  assert.equal((await get(key2)).status, 200);
  await api("POST", "/api/settings/status-key", { clear: true });
  assert.equal((await get(key2)).status, 401);
});

test("用户节点范围：默认全部节点；指定后订阅和各节点配置只含所选节点；删除节点后自动去掉", async () => {
  const r = await api("POST", "/api/servers", { name: "东京", cf_host: "n2.example.com" });
  const id2 = r.data.id, tok2 = r.data.token;
  await hello(tok2, { public_ip: "203.0.113.20" });
  const s2 = (await state()).servers.find((x) => x.id === id2);
  const re2 = s2.routes.find((x) => x.kind === "reality");
  await hello(tok2, { public_ip: "203.0.113.20", applied_version: s2.version, keys: { [re2.id]: { pbk: "PBKsecond", sni: "www.intel.com" } } });
  const uuids = async (tok, ip) => (await hello(tok, { public_ip: ip })).config.users.map((x) => x.uuid);

  // 新建时指定节点；空数组不允许
  assert.equal((await api("POST", "/api/users", { name: "只用东京", servers: [] })).status, 400);
  const nu = await api("POST", "/api/users", { name: "只用东京", servers: [id2] });
  const u3 = (await state()).users.find((x) => x.id === nu.data.id);
  assert.deepEqual(u3.servers, [id2]);
  assert.equal((await state()).users.find((x) => x.id === user.id).servers, null, "老用户默认全部节点");
  let n = names((await sub(u3.sub_token, "v2ray")).data);
  assert.ok(n.includes("东京-直连") && !n.some((x) => x.startsWith("洛杉矶")), "订阅只含所选节点");
  assert.ok(names((await sub(user.sub_token, "v2ray")).data).includes("东京-直连"), "全部节点的用户自动包含新节点");
  assert.ok(!(await uuids(srvToken, "203.0.113.10")).includes(u3.uuid), "未选的节点不下发这个用户");
  assert.ok((await uuids(tok2, "203.0.113.20")).includes(u3.uuid));

  // 编辑：改成全部节点、再改回指定
  assert.equal((await api("PATCH", `/api/users/${u3.id}`, { servers: [] })).status, 400);
  await api("PATCH", `/api/users/${u3.id}`, { servers: null });
  assert.equal((await state()).users.find((x) => x.id === u3.id).servers, null);
  assert.ok((await uuids(srvToken, "203.0.113.10")).includes(u3.uuid));
  await api("PATCH", `/api/users/${u3.id}`, { servers: [id2] });

  // 删除节点：从用户的节点范围里去掉
  await api("DELETE", `/api/servers/${id2}`);
  assert.deepEqual((await state()).users.find((x) => x.id === u3.id).servers, []);
  n = names((await sub(u3.sub_token, "v2ray")).data);
  assert.equal(n.length, 0, "节点都删了，订阅为空");
  await api("DELETE", `/api/users/${u3.id}`);
});

test("自动备份：定时存一份、可下载和恢复；恢复前先存当前数据；加密文件要对的密码", async () => {
  const cron = () => fetch(BASE + "/__scheduled?cron=*/5+*+*+*+*");
  const get = async () => (await api("GET", "/api/backups")).data.list;
  await cron();
  for (let i = 0; i < 60 && !(await get()).some((x) => x.kind === "auto"); i++) await new Promise((r) => setTimeout(r, 500));
  await cron(); await new Promise((r) => setTimeout(r, 1500));
  const list = await get();
  const auto = list.filter((x) => x.kind === "auto");
  assert.equal(auto.length, 1, "一天只存一份"); assert.ok(auto[0].servers >= 1 && auto[0].size > 0);
  const file = (await api("GET", `/api/backups/${auto[0].id}`)).data;
  assert.equal(file.app, "nodepilot"); assert.ok(!("metrics" in file.tables.servers[0]));

  const before = await state(), v = before.servers[0].version;
  const nu = (await api("POST", "/api/users", { name: "备份后新建" })).data;
  await hello(srvToken, { applied_version: v + 1 });
  assert.equal((await api("POST", `/api/backups/${auto[0].id}/restore`)).status, 200);
  const after = await state();
  assert.ok(!after.users.some((u) => u.id === nu.id));
  assert.ok((await hello(srvToken, { applied_version: v + 1 })).config, "节点手里的版本更大也要重新拉配置");
  const pre = (await api("GET", "/api/backups")).data.list.find((x) => x.kind === "pre");
  assert.equal((await api("POST", `/api/backups/${pre.id}/restore`)).status, 200);
  assert.ok((await state()).users.some((u) => u.id === nu.id), "能退回恢复之前");
  await api("DELETE", `/api/users/${nu.id}`);
  assert.equal((await api("GET", "/api/backups/99999")).status, 404);
  assert.equal((await call("GET", "/api/backups", undefined, { auth: false })).status, 401);

  // 加密文件：按面板的格式在这里加密一份，面板要能解开
  const c = globalThis.crypto, salt = "00112233445566778899aabbccddeeff", iv = c.getRandomValues(new Uint8Array(12)), pw = "correct horse battery";
  const base = await c.subtle.importKey("raw", new TextEncoder().encode(pw), "PBKDF2", false, ["deriveKey"]);
  const key = await c.subtle.deriveKey({ name: "PBKDF2", hash: "SHA-256", salt: Buffer.from(salt, "hex"), iterations: 100000 }, base, { name: "AES-GCM", length: 256 }, false, ["encrypt"]);
  const data = await c.subtle.encrypt({ name: "AES-GCM", iv }, key, zlib.gzipSync(JSON.stringify(file)));
  const enc = { app: "nodepilot-encrypted", v: 1, salt, iv: Buffer.from(iv).toString("base64"), data: Buffer.from(data).toString("base64") };
  const bad = await api("POST", "/api/restore", { file: enc, password: "wrong password!" });
  assert.equal(bad.status, 400); assert.match(bad.data.error, /密码不对/);
  assert.equal((await api("POST", "/api/restore", { file: enc, password: pw })).status, 200);

  // 没连 Telegram：密码太短不收；能设置但提示没发出去；状态不带密钥，备份文件也不带
  assert.equal((await api("POST", "/api/settings/backup", { password: "short" })).status, 400);
  assert.match((await api("POST", "/api/settings/backup", { password: pw })).data.error, /Telegram/);
  // 连上（假的）Telegram：收到的是加密文件，用密码能还原
  await api("POST", "/api/settings/telegram", { token: "123456:" + "a".repeat(35), chat: "42" });
  assert.equal((await api("POST", "/api/settings/backup", { password: pw })).status, 200);
  const up = tgGot.find((x) => x.url.endsWith("/sendDocument"));
  assert.match(up.body, /encrypted\.json/);
  const sentFile = JSON.parse(up.body.match(/\{"app":"nodepilot-encrypted".*\}/)[0]);
  assert.ok(!up.body.includes(user.sub_token) && !up.body.includes(user.uuid), "没有明文");
  assert.equal((await api("POST", "/api/restore", { file: sentFile, password: pw })).status, 200);
  assert.ok((await state()).users.some((u) => u.sub_token === user.sub_token));
  await api("POST", "/api/settings/telegram", { clear: true });
  const st = await state();
  assert.ok(st.backup.sent > 0 && !st.backup.err);
  assert.equal(st.backup.on, true); assert.ok(!JSON.stringify(st).includes("bk_key"));
  assert.ok(!(await api("GET", "/api/backup")).data.tables.settings.some((x) => x.k.startsWith("bk_")));
  await api("POST", "/api/settings/backup", { clear: true });
  assert.equal((await state()).backup.on, false);
});

test("订阅更新记录：记客户端和时间，线路变了标待更新，浏览器和聊天软件预览不算", async () => {
  await api("POST", "/api/users", { name: "订阅记录" });
  const me = async () => (await state()).users.find((u) => u.name === "订阅记录");
  const u = await me();
  assert.deepEqual(u.sub, []);
  await sub(u.sub_token, "", "TelegramBot (like TwitterBot)");
  await sub(u.sub_token, "", "Mozilla/5.0 (Macintosh) Safari/605");
  assert.deepEqual((await me()).sub, [], "预览不算更新");
  await sub(u.sub_token, "", "v2rayN/7.1");
  let x = await me();
  assert.equal(x.sub[0].app, "v2rayN"); assert.equal(x.sub[0].stale, false); assert.ok(Date.now() - x.sub[0].at < 60e3);
  assert.ok(!("sub_info" in x) && !JSON.stringify(await state()).includes('"salt"'));
  // 换端口后：旧客户端待更新；另一个客户端更新了只影响它自己
  const s = (await state()).servers.find((v) => v.last_seen && v.routes.some((r) => r.kind === "reality" && r.enabled && r.params.pbk));
  assert.equal((await api("POST", `/api/servers/${s.id}/action`, { action: "rotate" })).status, 200);
  assert.equal((await me()).sub[0].stale, true, "线路变了");
  await sub(u.sub_token, "clash", "clash-verge/v2.4");
  x = await me();
  assert.deepEqual(x.sub.map((v) => [v.app, v.stale]), [["Clash Verge", false], ["v2rayN", true]]);
  await sub(u.sub_token, "", "v2rayN/7.1");
  assert.ok((await me()).sub.every((v) => !v.stale));
  // 重置链接后清空
  await api("POST", `/api/users/${u.id}/reset`);
  assert.deepEqual((await me()).sub, []);
  await api("DELETE", `/api/users/${u.id}`);
});

test("在线状态：心跳里报最近有流量的用户，过一会儿变成上次使用", async () => {
  const id = (await api("POST", "/api/users", { name: "在线测试" })).data.id;
  const me = async () => (await state()).users.find((u) => u.id === id);
  let u = await me();
  assert.deepEqual(u.online, []); assert.equal(u.last_at, 0);
  await hello(srvToken, { active: { [id]: 20, "0": 1, "abc": 1, "99999": -5 } });
  u = await me();
  assert.equal(u.online.length, 1); assert.ok(Math.abs(Date.now() - 20e3 - u.last_at) < 10e3);
  await hello(srvToken, { active: { [id]: 400 } });
  u = await me();
  assert.deepEqual(u.online, []); assert.ok(Date.now() - u.last_at > 390e3);
  await call("POST", "/api/agent/traffic", { items: [{ uid: id, up: 1, down: 1 }] }, { auth: false, agent: srvToken });
  await hello(srvToken, {});   // 旧版 agent 不报 active
  u = await me();
  assert.deepEqual(u.online, []); assert.ok(Date.now() - u.last_at < 60e3, "按流量上报时间记上次使用");
  await api("DELETE", `/api/users/${id}`);
});

test("流量按月重置：到日子清零并恢复用户，没到不动；当月没有这一天按月底", async () => {
  const src = fs.readFileSync(path.join(ROOT, "worker/src/index.js"), "utf8");
  const due = new Function("today", src.match(/function resetDue[\s\S]*?\n}/)[0] + "; return resetDue;")(() => "");
  assert.equal(due(5, "2026-12-31"), "2026-12-05"); assert.equal(due(5, "2026-12-05"), "2026-12-05");
  assert.equal(due(5, "2027-01-04"), "2026-12-05"); assert.equal(due(31, "2027-02-27"), "2027-01-31");
  assert.equal(due(31, "2027-02-28"), "2027-02-28"); assert.equal(due(30, "2028-02-29"), "2028-02-29"); assert.equal(due(31, "2027-04-30"), "2027-04-30");

  const id = (await api("POST", "/api/users", { name: "月重置" })).data.id;
  const me = async () => (await state()).users.find((u) => u.id === id);
  const cron = async () => { await fetch(BASE + "/__scheduled?cron=*/5+*+*+*+*"); await new Promise((r) => setTimeout(r, 2000)); };
  await api("PATCH", `/api/users/${id}`, { quota_gb: 1, reset_day: 40 });
  assert.equal((await me()).reset_day, 31, "超出范围的截到 31");
  await api("PATCH", `/api/users/${id}`, { reset_day: 1 });
  await call("POST", "/api/agent/traffic", { items: [{ uid: id, up: 0, down: 2 * 1024 ** 3 }] }, { auth: false, agent: srvToken });
  await cron();
  let u = await me();
  assert.equal(u.blocked, "quota"); assert.ok(u.down > 0, "刚设置不会马上清零");
  // 把上次重置改到很久以前，模拟到了日子
  const b = (await api("GET", "/api/backup")).data;
  b.tables.users.find((x) => x.id === id).reset_at = "2020-01-01";
  assert.equal((await api("POST", "/api/restore", b)).status, 200);
  await cron();
  u = await me();
  assert.equal(u.up + u.down, 0); assert.equal(u.blocked, "", "清零后自动恢复");
  assert.ok((await state()).events.some((e) => e.msg.includes("「月重置」流量已按月重置，上个周期用了 2.0 GB")));
  await call("POST", "/api/agent/traffic", { items: [{ uid: id, up: 0, down: 500 }] }, { auth: false, agent: srvToken });
  await cron();
  assert.equal((await me()).down, 500, "一个周期只清一次");
  await api("DELETE", `/api/users/${id}`);
});

test("流量将尽、快到期、在线 IP 超限：各提醒一次", async () => {
  const id = (await api("POST", "/api/users", { name: "提醒测试" })).data.id;
  const cron = async () => { await fetch(BASE + "/__scheduled?cron=*/5+*+*+*+*"); await new Promise((r) => setTimeout(r, 2000)); };
  const evs = async (t) => (await state()).events.filter((e) => e.msg.includes("提醒测试") && e.msg.includes(t)).length;
  const me = async () => (await state()).users.find((u) => u.id === id);
  await api("PATCH", `/api/users/${id}`, { quota_gb: 1, expire_at: Date.now() + 2.5 * 864e5, ip_limit: 2 });
  await call("POST", "/api/agent/traffic", { items: [{ uid: id, up: 0, down: Math.round(0.855 * 1024 ** 3) }] }, { auth: false, agent: srvToken });
  await cron(); await cron();
  assert.equal(await evs("流量已用 85%"), 1); assert.equal(await evs("3 天后到期"), 1);
  await api("PATCH", `/api/users/${id}`, { reset_traffic: true, expire_at: Date.now() + 30 * 864e5 }); await cron();
  await call("POST", "/api/agent/traffic", { items: [{ uid: id, up: 0, down: Math.round(0.9 * 1024 ** 3) }] }, { auth: false, agent: srvToken });
  await cron();
  assert.equal(await evs("流量已用"), 2, "重置后新周期再提醒"); assert.equal(await evs("天后到期"), 1);

  const beat = (n) => hello(srvToken, { active: { [id]: 5 }, ips: { [id]: n, "0": 9 } });
  await beat(3);
  assert.equal((await me()).ips, 3); assert.equal(await evs("IP 在线"), 0, "刚超过先不提醒");
  // 把开始超限的时间改到 11 分钟前
  const b = (await api("GET", "/api/backup")).data, sv = b.tables.servers.find((s) => s.id === srvId);
  sv.online = JSON.stringify({ [id]: { t: Date.now(), n: 3, over: Date.now() - 660e3 } });
  for (const s of b.tables.servers) s.online ||= "{}";
  await api("POST", "/api/restore", b);
  await beat(3); await beat(3);
  assert.equal(await evs("同时有 3 个 IP 在线，超过上限 2"), 1);
  await beat(2);
  assert.equal((await me()).ips, 2);
  await api("DELETE", `/api/users/${id}`);
});

test("用户自助页：浏览器打开看到页面，客户端照常拿到订阅", async () => {
  const { id } = (await api("POST", "/api/users", { name: "</script>内部备注" })).data;
  await api("PATCH", `/api/users/${id}`, { quota_gb: 10, reset_day: 5 });
  const u = (await state()).users.find((x) => x.id === id);
  const get = (tk, h) => fetch(`${BASE}/s/${tk}`, { headers: h });
  const br = { "user-agent": "Mozilla/5.0 (iPhone) Safari/605", accept: "text/html,*/*" };
  const r = await get(u.sub_token, br), html = await r.text();
  assert.equal(r.status, 200); assert.match(r.headers.get("content-type"), /text\/html/); assert.equal(r.headers.get("cache-control"), "no-store");
  assert.ok(!/__(THEME|CLIENTS|DATA)__/.test(html) && html.includes("--panel:") && html.includes("shadowrocket:") && html.includes("sub://"), "模板都填上了");
  assert.ok(!html.includes("内部备注") && !html.includes(u.uuid) && !html.includes("vless://"), "不泄露备注和节点密钥");
  assert.match(html, /"quota":10737418240.*"reset":5/);
  assert.deepEqual((await state()).users.find((x) => x.id === id).sub, [], "看页面不算更新订阅");
  for (const h of [{ "user-agent": "v2rayN/7.1", accept: "text/html" }, { "user-agent": "Mozilla/5.0", accept: "*/*" }, { "user-agent": "clash-verge/v2" }])
    assert.ok(!(await (await get(u.sub_token, h)).text()).startsWith("<!DOCTYPE"), JSON.stringify(h));
  const no = await get("a".repeat(24), br);
  assert.equal(no.status, 404); assert.match(await no.text(), /const D = null/);
  await api("DELETE", `/api/users/${id}`);
});

test("状态缓存：新的检测记录、活动、优选 IP 马上能看到", async () => {
  const s = (await state()).servers.find((v) => v.last_seen);
  const n = (await state()).servers.find((v) => v.id === s.id).checks.length;
  const port = s.routes.find((r) => r.kind === "reality").port;
  await call("POST", "/api/agent/check", { ctrl_ok: 3, ctrl_tot: 3, results: [{ port, cn_ok: 9, cn_tcp: 9, cn_tot: 9, in_ok: 7, in_tot: 7 }] }, { auth: false, agent: srvToken });
  const c = (await state()).servers.flatMap((v) => v.checks);
  assert.ok(c.some((v) => v.detail.some((d) => d.cn_tot === 9 && d.in_tot === 7)), "新检测可见");
  assert.ok(n >= 0);
  const e0 = (await state()).events[0].id;
  await call("POST", "/api/login", { password: "test-password-123" }, { auth: false });
  assert.ok((await state()).events[0].id > e0, "新活动可见");
});

test("备份：导出再导入，数据不变，登录密码不变", async () => {
  await api("POST", "/api/settings/telegram", { chat: "12345" }).catch(() => {});
  const ex = await api("GET", "/api/backup");
  assert.equal(ex.status, 200);
  assert.match(ex.headers.get("content-disposition"), /nodepilot-backup-/);
  const b = ex.data;
  assert.ok(!b.tables.settings.some((x) => x.k === "pw" || x.k === "session_secret"), "不导出登录密码和会话密钥");
  const before = await state();
  await api("POST", "/api/users", { name: "导出后新建的" });
  assert.equal((await api("POST", "/api/restore", { foo: 1 })).status, 400);
  const bad = structuredClone(b); bad.tables.settings.push({ k: "pw", v: "pbkdf2:1:00:00" });
  const r = await api("POST", "/api/restore", bad);
  assert.equal(r.status, 200);
  const after = await state();
  assert.deepEqual(after.users.map((u) => [u.id, u.name, u.uuid, u.sub_token]), before.users.map((u) => [u.id, u.name, u.uuid, u.sub_token]));
  assert.deepEqual(after.servers.map((s) => s.routes.map((x) => [x.kind, x.port, x.enabled])), before.servers.map((s) => s.routes.map((x) => [x.kind, x.port, x.enabled])));
  assert.equal(after.servers[0].relays.length, before.servers[0].relays.length);
  assert.equal(after.servers[0].applied_version, 0, "导入后节点要重新拉配置");
  cookie = "";
  assert.equal((await call("POST", "/api/login", { password: "test-password-123" }, { auth: false })).status, 200, "密码没被备份里的 pw 覆盖");
  assert.ok((await hello(srvToken)).config, "节点令牌随备份恢复，agent 照常连上");
});
