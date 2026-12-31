-- NodePilot D1 表结构
CREATE TABLE IF NOT EXISTS settings (
  k TEXT PRIMARY KEY,
  v TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS servers (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  token_hash TEXT NOT NULL UNIQUE,
  public_ip TEXT,
  cf_host TEXT,                       -- 走 Cloudflare 的域名（橙色云），例如 n1.example.com
  custom_ips TEXT NOT NULL DEFAULT '',-- 手动填的优选 IP，空格/换行分隔；有值时优先于自动优选
  status TEXT NOT NULL DEFAULT 'new', -- new / ok / port_blocked / unstable / ip_blocked
  ok_streak INTEGER NOT NULL DEFAULT 0,
  version INTEGER NOT NULL DEFAULT 1, -- 期望的配置版本
  applied_version INTEGER NOT NULL DEFAULT 0,
  agent_version TEXT,
  xray_version TEXT,
  xray_running INTEGER NOT NULL DEFAULT 0,
  last_seen INTEGER,
  last_error TEXT,
  actions TEXT NOT NULL DEFAULT '[]', -- 待 agent 执行的动作：check / optimize
  busy_ports TEXT NOT NULL DEFAULT '[]', -- agent 上报的已被占用端口
  up INTEGER NOT NULL DEFAULT 0,
  down INTEGER NOT NULL DEFAULT 0,
  alerts TEXT NOT NULL DEFAULT '{}',     -- 已发出、尚未恢复的告警：offline / xray
  target_info TEXT NOT NULL DEFAULT '{}',  -- agent 上报的伪装站点检测结果
  target_extra TEXT NOT NULL DEFAULT '',   -- 用户自己加的候选伪装站点
  upgrade_at INTEGER NOT NULL DEFAULT 0,   -- 上次让 agent 自动升级的时间（避免反复触发）
  gp_info TEXT NOT NULL DEFAULT '{}',      -- agent 上报的 Globalping 额度状态
  xray_stopped INTEGER NOT NULL DEFAULT 0, -- 管理员手动停止了 Xray（agent 不自动拉起）
  metrics TEXT NOT NULL DEFAULT '{}',      -- 服务器资源：静态信息 + 近 15 分钟样本（agent 随心跳上报）
  online TEXT NOT NULL DEFAULT '{}',       -- 最近有流量的用户 {用户 id: {t: 时间, n: 在线 IP 数, over: 从何时起超限}}，agent 随心跳上报
  cdn_info TEXT NOT NULL DEFAULT '{}',     -- agent 上报的 CDN 线路检测结果 {host, at, dns, lines, err, fails}
  created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS routes (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  server_id INTEGER NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
  kind TEXT NOT NULL,                 -- reality / reality2（备用直连端口）/ cf / cfws / hy2 / ss
  port INTEGER NOT NULL,
  params TEXT NOT NULL DEFAULT '{}',  -- reality: {sni, pbk, sid}  cf: {path}
  enabled INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  uuid TEXT NOT NULL UNIQUE,
  sub_token TEXT NOT NULL UNIQUE,
  enabled INTEGER NOT NULL DEFAULT 1,
  created_at INTEGER NOT NULL,
  up INTEGER NOT NULL DEFAULT 0,
  down INTEGER NOT NULL DEFAULT 0,
  quota INTEGER NOT NULL DEFAULT 0,      -- 字节，0 = 不限
  expire_at INTEGER NOT NULL DEFAULT 0,  -- 毫秒时间戳，0 = 不限
  blocked TEXT NOT NULL DEFAULT '',      -- '' / quota / expired
  server_ids TEXT NOT NULL DEFAULT '',   -- '' = 全部节点；否则节点 id 的 JSON 数组
  last_at INTEGER NOT NULL DEFAULT 0,    -- 最近一次有流量
  reset_day INTEGER NOT NULL DEFAULT 0,  -- 每月几日清零已用流量，0 = 不自动重置
  reset_at TEXT NOT NULL DEFAULT '',     -- 上次重置的日期（北京时间）
  ip_limit INTEGER NOT NULL DEFAULT 0,   -- 同时在线 IP 数超过多少就提醒，0 = 不提醒
  warned TEXT NOT NULL DEFAULT '{}',     -- 已发过的提醒：{q: 流量将尽, e: 提醒过的到期时间, ip: 上次 IP 超限提醒时间}
  sub_info TEXT NOT NULL DEFAULT '{}'    -- 各客户端上次更新订阅：{客户端: {at, keys}}
);

CREATE TABLE IF NOT EXISTS checks (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  server_id INTEGER NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
  at INTEGER NOT NULL,
  verdict TEXT NOT NULL,              -- ok / port_blocked / ip_blocked / unknown
  detail TEXT NOT NULL                -- JSON：[{port, cn_ok, cn_tot, in_ok, in_tot, verdict}]
);
CREATE INDEX IF NOT EXISTS routes_server ON routes(server_id);
CREATE INDEX IF NOT EXISTS checks_server_at ON checks(server_id, at DESC);

CREATE TABLE IF NOT EXISTS cf_ips (
  server_id INTEGER NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
  ip TEXT NOT NULL,
  ms INTEGER NOT NULL,
  rank INTEGER NOT NULL,
  at INTEGER NOT NULL,
  PRIMARY KEY (server_id, ip)
);

CREATE TABLE IF NOT EXISTS login_fails (
  ip TEXT NOT NULL,
  at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS login_fails_ip ON login_fails(ip, at);

CREATE TABLE IF NOT EXISTS events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  server_id INTEGER,
  at INTEGER NOT NULL,
  msg TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS traffic_daily (
  day TEXT NOT NULL, server_id INTEGER NOT NULL, user_id INTEGER NOT NULL,
  up INTEGER NOT NULL DEFAULT 0, down INTEGER NOT NULL DEFAULT 0,
  PRIMARY KEY (day, server_id, user_id)
);

-- SOCKS5 落地出口
CREATE TABLE IF NOT EXISTS landings (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  server_id INTEGER NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  host TEXT NOT NULL,
  port INTEGER NOT NULL,
  user TEXT NOT NULL DEFAULT '',
  pass TEXT NOT NULL DEFAULT '',
  enabled INTEGER NOT NULL DEFAULT 1,
  salt TEXT NOT NULL,                  -- 派生节点 UUID 用，换了就让旧节点失效
  info TEXT NOT NULL DEFAULT '{}',     -- agent 检测结果：{ok, ip, ms, err, at}
  user_ids TEXT NOT NULL DEFAULT '[]', -- 哪些用户能用这个落地
  proto TEXT NOT NULL DEFAULT 'socks', -- socks / http
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS landings_server ON landings(server_id);
-- 中转入口：端口转发到落地节点的 Reality 端口。
-- via_id 不为空 = 面板里的另一台节点做中转（agent 自动配置转发，port 是它上面的监听端口）；
-- via_id 为空 = 第三方转发服务（host:port 是商家给的入口，转发目标由用户在商家后台填）；
-- sub_url 不为空 = 机场订阅做前置，不经端口转发。
CREATE TABLE IF NOT EXISTS relays (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  server_id INTEGER NOT NULL,
  via_id INTEGER,
  name TEXT NOT NULL,
  host TEXT NOT NULL DEFAULT '',
  port INTEGER NOT NULL DEFAULT 0,
  enabled INTEGER NOT NULL DEFAULT 1,
  all_users INTEGER NOT NULL DEFAULT 1,
  user_ids TEXT NOT NULL DEFAULT '[]',
  info TEXT NOT NULL DEFAULT '{}',
  sub_url TEXT NOT NULL DEFAULT '',    -- 不为空 = 机场订阅做前置（客户端链式代理，经 Shadowsocks 到落地）
  filter TEXT NOT NULL DEFAULT '',     -- 机场节点名筛选（正则），空 = 全部
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS relays_server ON relays(server_id);
CREATE INDEX IF NOT EXISTS relays_via ON relays(via_id);

-- 自动备份：每天一份（auto），恢复 / 导入前再存一份（pre），保留 30 天。data = base64(gzip(JSON))
CREATE TABLE IF NOT EXISTS backups (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  at INTEGER NOT NULL,
  kind TEXT NOT NULL,
  servers INTEGER NOT NULL DEFAULT 0,
  users INTEGER NOT NULL DEFAULT 0,
  data TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS backups_at ON backups(kind, at);
