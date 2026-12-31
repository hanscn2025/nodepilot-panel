#!/usr/bin/env python3
"""NodePilot agent —— 在 VPS 上运行，管理自己的 xray，定时检测是否被墙、做 Cloudflare IP 优选。

只往外连面板（HTTPS），不开任何管理端口。面板只能下发结构化配置（线路、端口、用户），
agent 不执行面板发来的任意命令。

配置：/etc/nodepilot/agent.json  {"panel": "https://np.example.com", "token": "..."}
运行：systemd 服务 nodepilot-agent（install.sh 会装好）
"""
import base64, concurrent.futures, hashlib, ipaddress, threading, io, json, os, platform, random, re, shlex, shutil, socket, ssl, subprocess, sys, time, urllib.request, urllib.error, zipfile

VERSION = "0.30.1"
XRAY_GOOD = "26.11.9"       # 推荐内核：完整测过的版本。首次安装和默认升级都用它；面板也从这里读，测过新版后只改这一处
CONF = "/etc/nodepilot/agent.json"
STATE_DIR = "/var/lib/nodepilot"
STATE = f"{STATE_DIR}/state.json"
XRAY_DIR = "/opt/nodepilot"
XRAY = f"{XRAY_DIR}/np-xray"          # 改名，方便和 3x-ui 的 xray 区分
XRAY_CONF = f"{STATE_DIR}/xray.json"
XRAY_CONF_NEW = f"{STATE_DIR}/xray.new.json"   # 扩展名必须是 .json，xray 靠它识别格式
CERT, KEY = f"{STATE_DIR}/cf.crt", f"{STATE_DIR}/cf.key"
HY_CERT, HY_KEY = f"{STATE_DIR}/hy2.crt", f"{STATE_DIR}/hy2.key"
API_PORT = 10885                      # xray 统计接口，只监听 127.0.0.1
TRAFFIC_EVERY = 5 * 60              # 流量每分钟从 xray 读一次、攒在本地，每 5 分钟报一次面板（省 Cloudflare 免费额度）
TRAFFIC_FILE = "/var/lib/nodepilot/traffic.json"   # 还没报的流量，agent 重启也不丢
XRAY_UNIT = "nodepilot-xray"
XRAY_USER = "np-xray"           # xray 用这个低权限用户运行（install.sh 创建），只能读它需要的配置和证书
UA = f"nodepilot-agent/{VERSION}"

HELLO_EVERY = 60                 # 心跳间隔：面板改配置后最多 1 分钟生效
CHECK_EVERY = 60 * 60
OPT_EVERY = 60 * 60          # 每小时测一小批 CF IP（Globalping 免费额度有限）
OPT_NEW = 7
OPT_COST = 12 * 3
POOL_EVERY = 12 * 60 * 60     # 每 12 小时刷新一次优选候选池（VPS 上筛掉不能用的 IP）
GP = "https://api.globalping.io/v1/measurements"
GP_LIMITS = "https://api.globalping.io/v1/limits"
GP_TOKEN = ""                # 面板下发的 Globalping token（可选）
GP_USE = ""                  # 这一轮用哪个额度：token 或 ""（匿名，按 VPS IP 计）
GP_STAT = {"auth": False, "bad": False, "low_at": 0, "left": None}
CHECK_COST = 10 + 2 * (10 + 8)   # 被墙检测一轮用掉的探针数（Globalping 按探针计额度）
BAK_COST = 10 + 8                # 开了备用直连端口时多用的
GP_RETRY = 15 * 60           # 额度不够时多久后再试

# Reality 伪装站点候选。要求：TLS1.3、支持 X25519MLKEM768（Xray 26.9.8+ 需要）、证书含该域名、支持 h2，
# 并且在本机用临时 Reality 服务端+客户端真实连通过，才会采用。面板里还能加自定义候选。
REALITY_SNI = ["dl.google.com", "www.amazon.com", "addons.mozilla.org", "www.nvidia.com", "www.cisco.com",
               "www.tesla.com", "www.samsung.com", "www.intel.com", "www.oracle.com", "www.amd.com"]
SNI_KEEP = 14 * 86400         # 换了伪装站点后，旧订阅里的站点名继续接受多久
LAND_EVERY = 10 * 60          # 每 10 分钟检测一次 SOCKS5 落地
TARGET_EVERY = 10 * 60        # 每 10 分钟检查一次当前伪装站点
TARGET_FAILS = 3              # 连续失败几次就自动换
SCAN_EVERY = 24 * 3600        # 每天重新扫描一次全部候选，刷新备用列表
CF_RANGES = ["104.16.0.0/13", "104.24.0.0/14", "172.64.0.0/13", "188.114.96.0/20", "190.93.240.0/20",
             "173.245.48.0/20", "141.101.64.0/18", "108.162.192.0/18"]
ASN = {4134: "ct", 4812: "ct", 4809: "ct", 4837: "cu", 17621: "cu", 17816: "cu", 4808: "cu",
       9929: "cu", 9808: "cm", 56040: "cm", 56041: "cm", 56042: "cm", 56044: "cm", 56046: "cm", 24400: "cm"}


def log(*a):
    print(time.strftime("%F %T"), *a, flush=True)


def load(path, default):
    try:
        with open(path) as f:
            return json.load(f)
    except Exception:
        return default


def save(path, data, mode=0o600):
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    with os.fdopen(fd, "w") as f:
        json.dump(data, f, indent=1)
    os.replace(tmp, path)


def http(method, url, data=None, headers=None, timeout=30):
    h = {"user-agent": UA, **(headers or {})}
    body = None
    if data is not None:
        body = json.dumps(data).encode()
        h["content-type"] = "application/json"
    req = urllib.request.Request(url, data=body, headers=h, method=method)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()
    except Exception as e:
        return 0, str(e).encode()


def run(cmd, **kw):
    """运行命令并收集文字输出。不用 capture_output / text：RHEL 8 系自带的 Python 3.6 没有"""
    return subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True, **kw)


def sh(*cmd, check=False):
    r = run(cmd)
    if check and r.returncode:
        raise RuntimeError(f"{' '.join(cmd)}: {r.stderr.strip() or r.stdout.strip()}")
    return r


# ---------------- xray 安装 ----------------
XRAY_FILES = ("np-xray", "geoip.dat", "geosite.dat")


def ensure_xray():
    if os.path.exists(XRAY):
        return
    log("下载 xray …")
    download_xray("v" + XRAY_GOOD, XRAY_DIR)
    log("xray 已安装：", XRAY_GOOD)


def download_xray(tag, dest):
    """下载官方发布包并校验 SHA256，解压 xray 和规则文件到 dest"""
    arch = "arm64-v8a" if platform.machine().lower() in ("aarch64", "arm64") else "64"
    base = f"https://github.com/XTLS/Xray-core/releases/download/{tag}/Xray-linux-{arch}.zip"
    st, z = http("GET", base, timeout=120)
    st2, dgst = http("GET", base + ".dgst")
    if st != 200 or st2 != 200:
        raise RuntimeError("下载 xray 失败")
    want = re.search(rb"SHA2-256=\s*([0-9a-f]{64})", dgst)
    if not want or hashlib.sha256(z).hexdigest() != want.group(1).decode():
        raise RuntimeError("xray 校验失败")
    os.makedirs(dest, exist_ok=True)
    with zipfile.ZipFile(io.BytesIO(z)) as zf:
        for name in ("xray", "geoip.dat", "geosite.dat"):
            with zf.open(name) as src, open(f"{dest}/{'np-xray' if name == 'xray' else name}", "wb") as dst:
                shutil.copyfileobj(src, dst)
    os.chmod(f"{dest}/np-xray", 0o755)


def xray_control(acts, state, err):
    """面板下发的内核操作：切换版本（xray:<版本> / upgrade_xray）、重启、停止、启动。返回新的错误信息"""
    want = next((a[5:] for a in acts if isinstance(a, str) and a.startswith("xray:")), None)
    if "upgrade_xray" in acts or want:
        state.pop("xray_stopped", None); save(STATE, state)      # 切换版本后内核一定是运行状态
        try:
            upgrade_xray(want)
            return None
        except Exception as e:
            log("内核切换：", e)
            return str(e)[:300]
    if "stop_xray" in acts:
        state["xray_stopped"] = True; save(STATE, state)
        if xray_running():
            collect_traffic()
        sh("systemctl", "stop", XRAY_UNIT)
        log("Xray 内核已手动停止")
    elif "start_xray" in acts or "restart_xray" in acts:
        state.pop("xray_stopped", None); save(STATE, state)
        if xray_running():
            collect_traffic()
        sh("systemctl", "restart", XRAY_UNIT)
        time.sleep(2)
        log(("Xray 内核已启动" if "start_xray" in acts else "Xray 内核已重启") if xray_running() else "Xray 内核没有运行起来")
    return err


def kernel_test(xray):
    """用新内核按现在的伪装站点真实连一次。现有内核也连不通时说明是站点或网络的问题，不算新内核不行"""
    for i in load(XRAY_CONF, {}).get("inbounds", []):
        r = i.get("streamSettings", {}).get("realitySettings")
        if r:
            host = r["dest"].rsplit(":", 1)[0]
            return real_test(host, xray=xray) or not real_test(host)
    return True


def upgrade_xray(tag=None):
    """切换 Xray 内核到指定版本（不指定则为推荐版本，可升级也可降级）：
    新内核先校验现有配置、再真实连一次，通过才替换；重启后没跑起来就换回旧版本"""
    cur = xray_version()
    tag = "v" + (tag or XRAY_GOOD).lstrip("v")
    if tag.lstrip("v") == cur:
        log(f"Xray 已是 {cur}，不用切换")
        return
    tmp = f"{XRAY_DIR}/.new"
    shutil.rmtree(tmp, ignore_errors=True)
    download_xray(tag, tmp)
    t = sh(f"{tmp}/np-xray", "run", "-test", "-c", XRAY_CONF)
    if t.returncode != 0:
        shutil.rmtree(tmp, ignore_errors=True)
        raise RuntimeError(f"Xray {tag} 不兼容当前配置，已放弃升级：{(t.stdout + t.stderr).strip()[-200:]}")
    if not kernel_test(f"{tmp}/np-xray"):
        shutil.rmtree(tmp, ignore_errors=True)
        raise RuntimeError(f"Xray {tag} 没通过连接测试，已放弃切换，仍用 {cur}")
    for f in XRAY_FILES:
        if os.path.exists(f"{XRAY_DIR}/{f}"):
            os.replace(f"{XRAY_DIR}/{f}", f"{XRAY_DIR}/{f}.bak")
        os.replace(f"{tmp}/{f}", f"{XRAY_DIR}/{f}")
    shutil.rmtree(tmp, ignore_errors=True)
    sh("systemctl", "restart", XRAY_UNIT)
    time.sleep(3)
    if not xray_running():
        for f in XRAY_FILES:
            if os.path.exists(f"{XRAY_DIR}/{f}.bak"):
                os.replace(f"{XRAY_DIR}/{f}.bak", f"{XRAY_DIR}/{f}")
        sh("systemctl", "restart", XRAY_UNIT)
        raise RuntimeError(f"Xray {tag} 启动失败，已换回 {cur}")
    log(f"Xray 内核已切换：{cur} → {tag.lstrip('v')}")


def xray_version():
    if not os.path.exists(XRAY):
        return ""
    m = re.search(r"Xray (\S+)", sh(XRAY, "version").stdout)
    return m.group(1) if m else ""


def xray_running():
    return sh("systemctl", "is-active", "--quiet", XRAY_UNIT).returncode == 0


# ---------------- 生成配置 ----------------
def gen_x25519():
    out = sh(XRAY, "x25519", check=True).stdout
    priv = re.search(r"Private\s*Key:\s*(\S+)", out, re.I)
    pub = re.search(r"(?:Public\s*Key|Password)[^:]*:\s*(\S+)", out, re.I)
    if not priv or not pub:
        raise RuntimeError("xray x25519 输出无法识别")
    return priv.group(1), pub.group(1)


def h2_latency(host):
    """TLS1.3 + ALPN h2 握手耗时（毫秒），不满足返回 None"""
    try:
        ctx = ssl.create_default_context()
        if hasattr(ssl, "TLSVersion"):
            ctx.minimum_version = ssl.TLSVersion.TLSv1_3
        else:                                   # Python 3.6
            ctx.options |= ssl.OP_NO_TLSv1 | ssl.OP_NO_TLSv1_1 | ssl.OP_NO_TLSv1_2
        ctx.set_alpn_protocols(["h2"])
        t0 = time.time()
        with socket.create_connection((host, 443), timeout=4) as s:
            with ctx.wrap_socket(s, server_hostname=host) as t:
                if t.selected_alpn_protocol() != "h2":
                    return None
        return round((time.time() - t0) * 1000)
    except Exception:
        return None


def probe_target(host):
    """用 xray tls ping 检查一个伪装站点，返回 {host, ok, ms, pq, why}"""
    res = {"host": host, "ok": False, "ms": None, "pq": False, "why": ""}
    try:
        out = run([XRAY, "tls", "ping", host], timeout=20).stdout
    except Exception:
        res["why"] = "检测超时"
        return res
    part = out.split("Pinging with SNI", 1)[1] if "Pinging with SNI" in out else ""
    if "Handshake succeeded" not in part:
        res["why"] = "握手失败"
        return res
    if "TLS 1.3" not in part:
        res["why"] = "不支持 TLS 1.3"
        return res
    res["pq"] = bool(re.search(r"Post-Quantum key exchange:\s+true", part))
    if not res["pq"]:
        res["why"] = "不支持 X25519MLKEM768"
        return res
    m = re.search(r"allowed domains:\s+\[(.*?)\]", part)
    names = (m.group(1).split() if m else [])
    if not any(n == host or (n.startswith("*.") and host.endswith(n[1:]) and host.count(".") == n.count(".")) for n in names):
        res["why"] = "证书不含该域名"
        return res
    ms = h2_latency(host)
    if ms is None:
        res["why"] = "不支持 h2"
        return res
    res.update(ok=True, ms=ms)
    return res


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def real_test(host, sni=None, xray=None):
    """在本机临时起 Reality 服务端 + 客户端，真的连一次，确认这个伪装站点能用。xray：换内核前用新内核测
    sni：客户端用另一个站点名连（换站后还没更新订阅的用户），确认也能通"""
    sni = sni or host
    import uuid as _uuid
    priv, pub = gen_x25519()
    uid, sp, cp = str(_uuid.uuid4()), free_port(), free_port()
    srv = {"log": {"loglevel": "none"}, "inbounds": [{"listen": "127.0.0.1", "port": sp, "protocol": "vless",
           "settings": {"decryption": "none", "clients": [{"id": uid, "flow": "xtls-rprx-vision"}]},
           "streamSettings": {"network": "tcp", "security": "reality", "realitySettings": {
               "dest": f"{host}:443", "serverNames": list(dict.fromkeys([host, sni])), "privateKey": priv, "shortIds": ["a1b2"]}}}],
           "outbounds": [{"protocol": "freedom"}]}
    cli = {"log": {"loglevel": "none"}, "inbounds": [{"listen": "127.0.0.1", "port": cp, "protocol": "socks"}],
           "outbounds": [{"protocol": "vless", "settings": {"address": "127.0.0.1", "port": sp,
                         "id": uid, "encryption": "none", "flow": "xtls-rprx-vision"},
                         "streamSettings": {"network": "tcp", "security": "reality", "realitySettings": {
                             "serverName": sni, "fingerprint": "chrome", "publicKey": pub, "shortId": "a1b2"}}}]}
    fs, fc = f"{STATE_DIR}/rt-s.json", f"{STATE_DIR}/rt-c.json"
    save(fs, srv); save(fc, cli)
    ps = subprocess.Popen([xray or XRAY, "run", "-c", fs], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    pc = subprocess.Popen([xray or XRAY, "run", "-c", fc], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        time.sleep(1.5)
        r = run(["curl", "-s", "-m", "10", "-o", "/dev/null", "-w", "%{http_code}", "-x", f"socks5h://127.0.0.1:{cp}",
                            "https://www.cloudflare.com/cdn-cgi/trace"], timeout=15)
        return r.stdout.strip() == "200"
    except Exception:
        return False
    finally:
        for p in (ps, pc):
            p.kill(); p.wait()
        for p in (fs, fc):
            try: os.remove(p)
            except OSError: pass


def risky_sni(host):
    """Xray 警告会增加 IP 被封风险的站点（规则和 Xray 源码一致）：不自动选用，手动指定仍可以"""
    return host.endswith((".ru", ".ir", ".cn")) or any(x in host for x in ("apple", "icloud", "microsoft"))


def scan_targets(state):
    """检查全部候选，结果按延迟排序存进 state['targets']['candidates']"""
    hosts = list(dict.fromkeys(REALITY_SNI + state.get("target_extra", [])))
    res = [probe_target(h) for h in hosts]
    res.sort(key=lambda x: (not x["ok"], x["ms"] or 99999))
    t = state.setdefault("targets", {})
    t["candidates"], t["scanned_at"] = res, int(time.time() * 1000)
    log("伪装站点扫描：可用 " + "、".join(f"{x['host']}({x['ms']}ms)" for x in res if x["ok"])[:300])
    return res


def pick_sni(state, old=None):
    """从候选里挑：检测通过 + 真实连通，按延迟优先。old 是正要换掉的站点：优先挑换过去后旧订阅还能用的"""
    spare = None
    for c in scan_targets(state):
        if c["ok"] and c["host"] != old and not risky_sni(c["host"]) and real_test(c["host"]):
            if not old or real_test(c["host"], old):
                log(f"Reality 伪装站点：{c['host']}（{c['ms']}ms，真实测试通过）")
                return c["host"]
            spare = spare or c["host"]
    if spare:
        return spare
    raise RuntimeError("没有可用的 Reality 伪装站点")


def switch_sni(k, t, new, why):
    cur, keep = k["sni"], real_test(new, k["sni"])
    k.pop("old", None); k.pop("old_until", None)
    if keep:
        k["old"], k["old_until"] = cur, int(time.time()) + SNI_KEEP
    k["sni"], t["fails"] = new, 0
    t["last_switch"] = {"from": cur, "to": new, "why": why, "keep": keep, "at": int(time.time() * 1000)}
    log(f"伪装站点 {cur} → {new}（{why}）" + ("，旧订阅继续可用" if keep else ""))


def check_targets(state, force_host=None):
    """定时检查当前伪装站点；连续失败 TARGET_FAILS 次（或面板要求换成指定站点）就换。返回是否改了配置"""
    changed = False
    t = state.setdefault("targets", {})
    for rid, k in state["keys"].items():
        if "priv" not in k:
            continue                      # 只处理 Reality
        cur = k["sni"]
        if k.get("old") and time.time() > k.get("old_until", 0):
            k.pop("old"); k.pop("old_until", None); changed = True
        if force_host and force_host != cur:
            if probe_target(force_host)["ok"] and real_test(force_host):
                switch_sni(k, t, force_host, "手动指定"); changed = True
                t["risk_done"] = True             # 以后手动选了有风险的站点，也尊重选择
            else:
                t["last_error"] = f"{force_host} 没通过检测，未切换"
            continue
        r = probe_target(cur)
        t["current"] = {**r, "at": int(time.time() * 1000)}
        t["fails"] = 0 if r["ok"] else t.get("fails", 0) + 1
        risk = risky_sni(cur) and not t.get("risk_done")      # 旧版本选的有风险的站点，自动换一次
        if risk or t["fails"] >= TARGET_FAILS:
            try:
                switch_sni(k, t, pick_sni(state, cur), "原站点会增加 IP 被封的风险" if risk else f"连续 {TARGET_FAILS} 次检测失败：{r['why']}")
                changed = t["risk_done"] = True
            except Exception as e:
                t["last_error"] = str(e)
    return changed


def for_xray(path):
    """让 xray 的运行用户能读：属组 np-xray、权限 640。老安装没有这个用户时保持 600"""
    try:
        import grp
        os.chown(path, 0, grp.getgrnam(XRAY_USER).gr_gid)
        os.chmod(path, 0o640)
    except (KeyError, OSError):
        pass


def ensure_cert():
    if os.path.exists(CERT) and os.path.exists(KEY):
        return
    # 自签证书：Cloudflare 的 SSL 模式用“完全”（Full），不校验源站证书
    sh("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
       "-days", "3650", "-subj", "/CN=nodepilot", "-keyout", KEY, "-out", CERT, check=True)
    os.chmod(KEY, 0o600)
    for_xray(KEY)


def ensure_hy2_cert(sni):
    """Hy2 用自签证书，客户端靠证书指纹（pinSHA256）校验，返回指纹"""
    if not (os.path.exists(HY_CERT) and os.path.exists(HY_KEY)):
        sh("openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
           "-days", "3650", "-subj", f"/CN={sni}", "-addext", f"subjectAltName=DNS:{sni}",
           "-keyout", HY_KEY, "-out", HY_CERT, check=True)
        os.chmod(HY_KEY, 0o600)
        for_xray(HY_KEY)
    der = ssl.PEM_cert_to_DER_cert(open(HY_CERT).read())
    h = hashlib.sha256(der).hexdigest().upper()
    return ":".join(h[i:i + 2] for i in range(0, 64, 2))


# CDN 线路的来源是 Cloudflare 的 IP，真实 IP 在 X-Forwarded-For 里；带 CF-Connecting-IP 才采信。只用来数在线 IP
CF_XFF = {"trustedXForwardedFor": ["CF-Connecting-IP"]}


def build(cfg, state):
    users = cfg["users"]
    # 流量统计按 email 区分用户；走落地的派生用户 email 带上落地编号，路由按它分流
    em = lambda u: f"u{u['id']}" + (f"-l{u['lid']}" if u.get("lid") else "")
    inbounds, extra_rules = [], []
    main_key = None
    # 备用直连端口和主端口共用密钥、目标站，只是端口不同：先处理主端口
    for r in sorted(cfg["routes"], key=lambda r: r["kind"] == "reality2"):
        rid = str(r["id"])
        if r["kind"] == "reality2" and not main_key:
            continue                      # 主端口没开，备用端口不单独存在
        if r["kind"] in ("reality", "reality2"):
            k = state["keys"].get(rid)
            if r["kind"] == "reality2":
                k = main_key
                state["keys"][rid] = {"pbk": k["pbk"], "sni": k["sni"]}    # 不带 priv：目标站检查只看主端口那份
            elif not k:
                priv, pub = gen_x25519()
                k = state["keys"][rid] = {"priv": priv, "pbk": pub, "sni": pick_sni(state)}
            if r["kind"] == "reality":
                main_key = k
            inbounds.append({
                "tag": f"reality-{rid}", "listen": "0.0.0.0", "port": r["port"], "protocol": "vless",
                "settings": {"decryption": "none", "clients": [
                    {"id": u["uuid"], "flow": "xtls-rprx-vision", "email": em(u)} for u in users]},
                "streamSettings": {"network": "tcp", "security": "reality", "realitySettings": {
                    "dest": f"{k['sni']}:443", "serverNames": [k["sni"]] + ([k["old"]] if k.get("old") else []), "privateKey": k["priv"],
                    "shortIds": [r["params"].get("sid", "")]}},
                "sniffing": {"enabled": True, "destOverride": ["http", "tls", "quic"]},
            })
        elif r["kind"] == "cf":
            ensure_cert()
            inbounds.append({
                "tag": f"cf-{rid}", "listen": "0.0.0.0", "port": r["port"], "protocol": "vless",
                "settings": {"decryption": "none", "clients": [
                    {"id": u["uuid"], "email": em(u)} for u in users]},
                "streamSettings": {"network": "xhttp", "security": "tls",
                                   "tlsSettings": {"alpn": ["h2", "http/1.1"], "certificates": [{"certificateFile": CERT, "keyFile": KEY}]},
                                   "xhttpSettings": {"path": r["params"]["path"], "mode": "auto"}, "sockopt": CF_XFF},
                "sniffing": {"enabled": True, "destOverride": ["http", "tls", "quic"]},
            })
        elif r["kind"] == "cfws":
            ensure_cert()
            inbounds.append({
                "tag": f"cfws-{rid}", "listen": "0.0.0.0", "port": r["port"], "protocol": "vless",
                "settings": {"decryption": "none", "clients": [{"id": u["uuid"], "email": em(u)} for u in users]},
                "streamSettings": {"network": "ws", "security": "tls",
                                   "tlsSettings": {"alpn": ["http/1.1"], "certificates": [{"certificateFile": CERT, "keyFile": KEY}]},
                                   "wsSettings": {"path": r["params"]["path"]}, "sockopt": CF_XFF},
                "sniffing": {"enabled": True, "destOverride": ["http", "tls", "quic"]},
            })
        elif r["kind"] == "ss":
            # Shadowsocks 2022 入站：给机场节点 / 中转机做链式代理的落地。全程加密，密钥不在网络上传，不需要来源白名单
            tag = f"ss-{rid}"
            inbounds.append({"tag": tag, "listen": "0.0.0.0", "port": r["port"], "protocol": "shadowsocks",
                             "settings": {"method": r["params"]["method"], "password": r["params"]["key"], "network": "tcp,udp"},
                             "sniffing": {"enabled": True, "destOverride": ["http", "tls", "quic"]}})
            extra_rules.append({"type": "field", "inboundTag": [tag], "outboundTag": "direct"})
        elif r["kind"] == "hy2":
            sni = r["params"].get("sni") or "www.bing.com"
            state["keys"][rid] = {"pin": ensure_hy2_cert(sni), "sni": sni}
            inbounds.append({
                "tag": f"hy2-{rid}", "listen": "0.0.0.0", "port": r["port"], "protocol": "hysteria",
                "settings": {"version": 2, "clients": [{"auth": u["uuid"], "email": em(u)} for u in users]},
                "streamSettings": {"network": "hysteria", "security": "tls",
                                   "tlsSettings": {"alpn": ["h3"], "certificates": [{"certificateFile": HY_CERT, "keyFile": HY_KEY}]},
                                   "hysteriaSettings": {"version": 2}},
                "sniffing": {"enabled": True, "destOverride": ["http", "tls", "quic"]},
            })
    # 给别的节点做中转：端口转发（dokodemo-door）到落地的 Reality 端口，不解密，流量记到本节点
    for x in cfg.get("relays_in") or []:
        tag = f"relay-{int(x['id'])}"
        inbounds.append({"tag": tag, "listen": "0.0.0.0", "port": int(x["port"]), "protocol": "dokodemo-door",
                         "settings": {"address": x["dest"], "port": int(x["dport"]), "network": "tcp"}})
        extra_rules.append({"type": "field", "inboundTag": [tag], "outboundTag": "direct"})
    # 出口代理（SOCKS5 / HTTP）：派生用户的流量从对应落地出去。地址直接写在 settings 里：Xray 26.12.22 起不再认 servers / vnext 嵌套写法
    outbounds = [{"tag": "direct", "protocol": "freedom"}, {"tag": "block", "protocol": "blackhole"}]
    land_rules = []
    for l in cfg.get("lands") or []:
        srv = {"address": l["host"], "port": int(l["port"])}
        if l.get("user"):
            srv["user"], srv["pass"] = l["user"], l.get("pass", "")
        outbounds.append({"tag": f"land-{l['id']}", "protocol": "http" if l.get("proto") == "http" else "socks", "settings": srv})
        emails = [em(u) for u in users if u.get("lid") == l["id"]]
        if emails:
            land_rules.append({"type": "field", "user": emails, "outboundTag": f"land-{l['id']}"})
    return {
        "log": {"loglevel": "warning"},
        "stats": {},
        "api": {"tag": "api", "listen": f"127.0.0.1:{API_PORT}", "services": ["StatsService", "HandlerService"]},
        "policy": {"levels": {"0": {"statsUserUplink": True, "statsUserDownlink": True, "statsUserOnline": True}},
                   "system": {"statsInboundUplink": True, "statsInboundDownlink": True}},
        "inbounds": inbounds,
        "outbounds": outbounds,
        "routing": {"rules": [
            {"type": "field", "ip": ["geoip:private"], "outboundTag": "block"},
            {"type": "field", "protocol": ["bittorrent"], "outboundTag": "block"},
            *land_rules,
            *extra_rules,
        ]},
    }


def conf_hash(conf):
    """配置和证书内容的指纹：和正在运行的一样就不用重启 xray"""
    h = hashlib.sha256(json.dumps(conf, sort_keys=True).encode())
    for f in (CERT, HY_CERT):
        if os.path.exists(f):
            with open(f, "rb") as fh:
                h.update(fh.read())
    return h.hexdigest()


def added_users(old, new):
    """新旧配置只差“多了用户”时，返回只含新增用户的入站列表；有别的变化返回 None。
    减少用户不算：xray 删掉用户不会断开已有的连接，停用、超额的人还能接着用，必须重启"""
    strip = lambda c: {**c, "inbounds": [{**i, "settings": {**i.get("settings", {}), "clients": None}} for i in c.get("inbounds", [])]}
    if not old or strip(old) != strip(new):
        return None
    out = []
    for a, b in zip(old["inbounds"], new["inbounds"]):
        ca, cb = a["settings"].get("clients") or [], b["settings"].get("clients") or []
        if any(c not in cb for c in ca):
            return None
        more = [c for c in cb if c not in ca]
        if more and not ca:
            return None                         # 原来一个用户都没有的入站，稳妥起见重启
        if more:
            out.append({**b, "settings": {**b["settings"], "clients": more}})
    return out


def hot_add(inbounds):
    """不重启，直接把新用户加进运行中的 xray。没全部加上返回 False，由调用方重启"""
    if not inbounds:
        return False
    f = f"{STATE_DIR}/adduser.json"
    try:
        save(f, {"inbounds": inbounds}, 0o600)
        r = sh(XRAY, "api", "adu", f"--server=127.0.0.1:{API_PORT}", f)
        n = re.search(r"Added (\d+) user", r.stdout + r.stderr, re.I)
        return r.returncode == 0 and bool(n) and int(n[1]) == sum(len(i["settings"]["clients"]) for i in inbounds)
    finally:
        if os.path.exists(f):
            os.remove(f)


def apply(cfg, state):
    ensure_xray()
    state["target_extra"] = [h for h in cfg.get("target_extra", []) if re.fullmatch(r"[a-z0-9.-]{4,100}", h)]
    conf = build(cfg, state)
    want = conf_hash(conf)
    save(XRAY_CONF_NEW, conf, 0o600)
    for_xray(XRAY_CONF_NEW)
    t = sh(XRAY, "run", "-test", "-c", XRAY_CONF_NEW)
    if t.returncode:
        raise RuntimeError("xray 配置检查失败：" + (t.stdout + t.stderr)[-300:])
    old = load(XRAY_CONF, {})
    os.replace(XRAY_CONF_NEW, XRAY_CONF)
    done = state.pop("xray_conf", None)         # 正在运行的那份配置的指纹；重启成功后才写回
    if done == want and xray_running():         # 内容没变（别的节点改了用户、升级 agent 等）：不重启，用户不断线
        state["xray_conf"] = want
    elif done and done == conf_hash(old) and xray_running() and hot_add(added_users(old, conf)):
        state["xray_conf"] = want               # 只多了用户：直接加进去，别人不断线
        log("已加入新用户，没有重启 xray")
    elif not state.get("xray_stopped"):         # 管理员手动停止了内核：只更新配置，不启动
        if xray_running():
            collect_traffic()                   # 重启会清零 xray 的计数，先把没读的流量收走
        sh("systemctl", "restart", XRAY_UNIT, check=True)
        time.sleep(2)
        if not xray_running():
            raise RuntimeError("xray 启动失败：" + sh("journalctl", "-u", XRAY_UNIT, "-n", "5", "--no-pager").stdout[-300:])
        state["xray_conf"] = want
    open_firewall([(r["port"], "udp" if r["kind"] == "hy2" else "tcp") for r in cfg["routes"]] +
                  [(r["port"], "udp") for r in cfg["routes"] if r["kind"] == "ss"] +
                  [(int(x["port"]), "tcp") for x in cfg.get("relays_in") or []])
    state["applied_version"] = cfg["version"]
    state["last_cfg"] = cfg
    state["routes"] = cfg["routes"]
    state["cf_host"] = cfg.get("cf_host")
    state["keys"] = {k: v for k, v in state["keys"].items() if k in {str(r["id"]) for r in cfg["routes"]}}
    save(STATE, state)
    log(f"已应用配置 v{cfg['version']}：" + "，".join([f"{r['kind']}:{r['port']}" for r in cfg["routes"]] +
                                                     [f"中转:{x['port']}→{x['dest']}:{x['dport']}" for x in cfg.get("relays_in") or []]))


def open_firewall(ports):
    if shutil.which("ufw") and "Status: active" in sh("ufw", "status").stdout:
        for p, proto in ports:
            sh("ufw", "allow", f"{p}/{proto}")
    elif shutil.which("firewall-cmd") and sh("firewall-cmd", "--state").returncode == 0:
        for p, proto in ports:
            sh("firewall-cmd", "--permanent", f"--add-port={p}/{proto}")
        sh("firewall-cmd", "--reload")


def busy_ports():
    out = sh("ss", "-tulnpH").stdout   # TCP 和 UDP 都算（Hy2 用 UDP）
    ports = set()
    for line in out.splitlines():
        if "np-xray" in line:
            continue
        parts = line.split()
        m = re.search(r":(\d+)\s", (parts[4] if len(parts) > 4 else "") + " ")
        if m:
            ports.add(int(m.group(1)))
    return sorted(ports)


def public_ip():
    for u in ("https://api.ipify.org", "https://ipv4.icanhazip.com"):
        st, b = http("GET", u, timeout=8)
        ip = b.decode(errors="ignore").strip()
        if st == 200 and re.fullmatch(r"\d+\.\d+\.\d+\.\d+", ip):
            return ip
    return ""


# ---------------- 升级 ----------------
def upgrade(panel):
    """面板让升级：用 systemd-run 在 agent 自己的进程组之外跑安装脚本（脚本最后会重启 agent）"""
    q = shlex.quote(panel)
    cmd = f"curl -fsSL {q}/install.sh | bash -s -- --update {q}"
    unit = f"nodepilot-upgrade-{int(time.time())}"
    r = sh("systemd-run", f"--unit={unit}", "--collect", "--quiet", "/bin/bash", "-c", cmd)
    log("开始升级 agent" if r.returncode == 0 else f"升级启动失败：{(r.stderr or r.stdout).strip()[:200]}")


# ---------------- 流量统计 ----------------
def load_pending():
    try:
        with open(TRAFFIC_FILE) as f:
            return {k: {"up": int(v["up"]), "down": int(v["down"])} for k, v in json.load(f).items()}
    except Exception:
        return {}


PENDING = load_pending()
ACTIVE = {}          # 用户 id -> 最近一次有流量的时间，随心跳报给面板显示在线状态


def collect_traffic():
    """从 xray 读出并清零计数，累加到本地（每分钟一次；重启 xray 前也读一次）"""
    r = sh(XRAY, "api", "statsquery", f"--server=127.0.0.1:{API_PORT}", "-reset")
    if r.returncode != 0 or not r.stdout.strip():
        return
    got = False
    for st in json.loads(r.stdout).get("stat", []):
        m = (re.fullmatch(r"user>>>u(\d+)(?:-l\d+)?>>>traffic>>>(uplink|downlink)", st.get("name", ""))
             or re.fullmatch(r"inbound>>>(?:ss|relay)-\d+>>>traffic>>>(uplink|downlink)()", st.get("name", "")))
        if m and st.get("value"):
            if m.re.pattern.startswith("inbound"):
                key, direction = "0", m.group(1)      # SS 入站和端口转发没有用户，记到节点（uid 0）
            else:
                key, direction = m.group(1), m.group(2)
            d = PENDING.setdefault(key, {"up": 0, "down": 0})
            d["up" if direction == "uplink" else "down"] += int(st["value"])
            if key != "0":
                ACTIVE[key] = time.time()
            got = True
    if got:
        save(TRAFFIC_FILE, PENDING)


def active_users():
    """最近 10 分钟有流量的用户：{用户 id: 几秒前}。报“几秒前”而不是时间点，VPS 时钟不准也不影响"""
    t = time.time()
    for k in [k for k, v in ACTIVE.items() if not 0 <= t - v < 600]:
        del ACTIVE[k]
    return {k: int(t - v) for k, v in ACTIVE.items()}


def online_ips():
    """每个用户同时在线的 IP 数。只报数量，IP 本身不离开 VPS。
    同一台设备可能直连走 IPv4、CDN 走 IPv6，所以两种分开数、取大的。内核太旧不支持时返回空"""
    r = sh(XRAY, "api", "statsonlineiplist", f"--server=127.0.0.1:{API_PORT}", "-all")
    if r.returncode != 0 or not r.stdout.strip():
        return {}
    seen = {}
    for u in json.loads(r.stdout).get("users") or []:
        m = re.fullmatch(r"u(\d+)(?:-l\d+)?", u.get("email", ""))
        if m:
            seen.setdefault(m.group(1), set()).update(x["ip"].strip("[]") for x in u.get("ips") or [] if x.get("ip"))
    out = {}
    for k, ips in seen.items():
        v6 = sum(":" in x for x in ips)
        out[k] = max(v6, len(ips) - v6)
    return out


def report_traffic(panel, token):
    if not PENDING:
        return
    items = [{"uid": int(k), **v} for k, v in PENDING.items()]
    st, _ = http("POST", panel + "/api/agent/traffic", {"items": items}, {"authorization": "Bearer " + token})
    if st == 200:
        PENDING.clear()          # 上报失败就留着，下次一起报
        save(TRAFFIC_FILE, PENDING)


# ---------------- SOCKS5 落地检测 ----------------
def proxy_err(code, stderr, has_user):
    """curl 经代理失败的原因。97 是所有 SOCKS5 握手错误，要看文字才能分清"""
    t = stderr.lower()
    if code == 97 or code == 7 and ("socks5" in t or "authentication method" in t):      # curl 7.73 以前握手错误也报 7
        if "rejected" in t:
            return "用户名或密码错误"
        if "no authentication method" in t:
            return "代理不接受密码认证，可能要在商家后台加 IP 白名单" if has_user else "代理需要用户名和密码"
        if "invalid version" in t:
            return "不是 SOCKS5 代理，请改用 http:// 开头的地址"
        return "代理拒绝了连接"
    if code in (56, 7) and "407" in t:
        return "用户名或密码错误"
    if code == 56 and ("connect tunnel failed" in t or "from proxy after connect" in t):     # 后一种是 curl 7.x 的说法
        return "代理拒绝了连接"
    return {5: "无法解析代理地址", 7: "无法连接代理", 28: "连接超时", 52: "代理没有响应，协议可能选错了",
            56: "代理断开了连接，协议可能选错了"}.get(code, f"检测失败（curl 退出码 {code}）")


def test_land(l):
    """直接经落地访问 ipify，拿到出口 IP 和耗时"""
    scheme = "http" if l.get("proto") == "http" else "socks5h"
    cfgtxt = f'proxy = "{scheme}://{l["host"]}:{int(l["port"])}"\n'
    if l.get("user"):
        esc = lambda x: x.replace("\\", "\\\\").replace('"', '\\"')
        cfgtxt += f'proxy-user = "{esc(l["user"])}:{esc(l.get("pass", ""))}"\n'
    r = run(["curl", "-sS", "-m", "12", "-K", "-", "-w", "\n%{http_code} %{time_total}", "https://api.ipify.org"], input=cfgtxt)
    out = r.stdout.strip().splitlines()
    res = {"ok": False, "ip": "", "ms": 0, "err": "", "at": int(time.time() * 1000)}
    if r.returncode == 0 and len(out) >= 2 and out[-1].startswith("200 "):
        ip = out[-2].strip()
        if re.fullmatch(r"\d+\.\d+\.\d+\.\d+", ip):
            res.update(ok=True, ip=ip, ms=round(float(out[-1].split()[1]) * 1000))
            return res
    res["err"] = proxy_err(r.returncode, r.stderr, bool(l.get("user")))
    return res


def check_lands(state):
    lands = (state.get("last_cfg") or {}).get("lands") or []
    if not lands:
        state["lands"] = {}
        return
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
        res = dict(zip([str(l["id"]) for l in lands], ex.map(test_land, lands)))
    state["lands"] = res
    log("落地检测：" + "，".join(f"#{k} {'通 ' + v['ip'] + ' ' + str(v['ms']) + 'ms' if v['ok'] else v['err']}" for k, v in res.items()))


# ---------------- 中转入口检测 ----------------
def test_relay(x, sni):
    """经中转入口和本机的 Reality 做 TLS 握手：Reality 会把未认证的握手交给目标站，能拿到证书就说明 入口 → 中转 → 本机 整条通"""
    res = {"ok": False, "ms": 0, "err": "", "at": int(time.time() * 1000)}
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    t0 = time.time()
    try:
        with socket.create_connection((x["host"], int(x["port"])), timeout=8) as raw:
            with ctx.wrap_socket(raw, server_hostname=sni) as t:
                t.do_handshake()
        res.update(ok=True, ms=round((time.time() - t0) * 1000))
    except socket.timeout:
        res["err"] = "连接超时"
    except ConnectionRefusedError:
        res["err"] = "入口拒绝连接"
    except socket.gaierror:
        res["err"] = "无法解析入口地址"
    except (ssl.SSLError, ConnectionResetError, OSError) as e:
        res["err"] = "TLS 握手失败，请检查转发目标" if isinstance(e, (ssl.SSLError, ConnectionResetError)) else f"连接失败：{str(e)[:60]}"
    return res


def check_relays(state):
    cfg = state.get("last_cfg") or {}
    checks = cfg.get("relay_checks") or []
    re_route = next((r for r in cfg.get("routes") or [] if r["kind"] == "reality"), None)
    sni = (state["keys"].get(str(re_route["id"])) or {}).get("sni") if re_route else None
    if not checks or not sni:
        state["relays"] = {}
        return
    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as ex:
        res = dict(zip([str(x["id"]) for x in checks], ex.map(lambda x: test_relay(x, sni), checks)))
    state["relays"] = res
    log("中转检测：" + "，".join(f"#{k} {'通 ' + str(v['ms']) + 'ms' if v['ok'] else v['err']}" for k, v in res.items()))


# ---------------- CDN 线路检测 ----------------
# Cloudflare 全部 IPv4 网段（https://www.cloudflare.com/ips-v4），用来判断域名有没有开代理
CF_ALL = [ipaddress.ip_network(x) for x in (
    "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22", "141.101.64.0/18", "108.162.192.0/18",
    "190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22", "198.41.128.0/17", "162.158.0.0/15", "104.16.0.0/13",
    "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22")]
# 浏览器 UA：和客户端一致；默认 UA 会被 Cloudflare 的浏览器完整性检查拦下，造成误报
CDN_UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36"


def cdn_why(code, port):
    """Cloudflare 返回的状态码 → 原因和处理办法"""
    if code == 521:
        return f"VPS 拒绝连接，请放行端口 {port}"
    if code in (522, 523, 524):
        return f"Cloudflare 连不上 VPS，请放行端口 {port}，并确认 A 记录是本机 IP"
    if code in (400, 520, 525, 526):
        return "SSL/TLS 模式不对，请在 Cloudflare 改为「完全」"
    if code in (403, 429, 503):
        return "被 Cloudflare 安全规则拦截，请为这个域名放行"
    if code in (301, 302, 307, 308):
        return "被 Cloudflare 重定向规则跳转，请排除这个域名"
    if code == 404:
        return "请求没有到达本节点，请确认 A 记录是本机 IP"
    return f"Cloudflare 返回 {code}"


def test_cdn_line(ip, host, kind, port, path):
    """从 VPS 出发，经 Cloudflare 绕回本机的 Xray。路径是随机的，只有本机 Xray 会这样应答：
    WebSocket 返回 101；XHTTP 带 X-Padding 头。能收到就说明 域名 → Cloudflare → 端口 → Xray 整条通"""
    res = {"ok": False, "ms": 0, "err": ""}
    if kind == "cfws":
        req = f"GET {path} HTTP/1.1\r\nHost: {host}:{port}\r\nUser-Agent: {CDN_UA}\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n" \
              f"Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: {base64.b64encode(os.urandom(16)).decode()}\r\n\r\n"
    else:
        req = f"GET {path.rstrip('/')}/?x_padding={'X' * 200} HTTP/1.1\r\nHost: {host}:{port}\r\nUser-Agent: {CDN_UA}\r\nConnection: close\r\n\r\n"
    t0 = time.time()
    try:
        with socket.create_connection((ip, int(port)), timeout=8) as raw:
            with ssl.create_default_context().wrap_socket(raw, server_hostname=host) as t:
                t.settimeout(20)            # Cloudflare 连不上源站时约 19 秒才返回 522
                t.sendall(req.encode())
                buf = b""
                while b"\r\n\r\n" not in buf and len(buf) < 16384:
                    d = t.recv(4096)
                    if not d:
                        break
                    buf += d
    except ssl.SSLError as e:
        cert = isinstance(e, ssl.SSLCertVerificationError) or "HANDSHAKE_FAILURE" in str(e)
        res["err"] = "Cloudflare 没有这个域名的证书，免费证书只支持一级子域名" if cert else "TLS 连接中断"
        return res
    except OSError:                          # 含超时
        res["err"] = "连接超时或中断"
        return res
    head = buf.split(b"\r\n\r\n")[0].decode("latin-1").lower()
    m = re.match(r"http/1\.[01] (\d{3})", head)
    code = int(m.group(1)) if m else 0
    if code == 101 if kind == "cfws" else "\nx-padding:" in head:
        res.update(ok=True, ms=round((time.time() - t0) * 1000))
    else:
        res["err"] = cdn_why(code, port) if code else "Cloudflare 没有响应"
    return res


def test_cdn(host, routes):
    res = {"host": host, "at": int(time.time() * 1000), "dns": "", "lines": {}, "err": ""}
    try:
        ip = socket.getaddrinfo(host, None, socket.AF_INET, socket.SOCK_STREAM)[0][4][0]
    except OSError:
        res.update(dns="none", err="域名没有解析，请在 Cloudflare 添加 A 记录")
        return res
    if not any(ipaddress.ip_address(ip) in n for n in CF_ALL):
        res.update(dns="direct", err="域名没有开启 Cloudflare 代理（橙色云）")
        return res
    res["dns"] = "proxied"

    def one(r):
        a = (ip, host, r["kind"], r["port"], r["params"]["path"])
        x = test_cdn_line(*a)
        if not x["ok"]:                      # 偶发失败先复测一次
            time.sleep(3)
            x = test_cdn_line(*a)
        return x
    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as ex:
        res["lines"] = dict(zip([r["kind"] for r in routes], ex.map(one, routes)))
    return res


def cdn_key(cfg):
    return cfg.get("cf_host"), [(r["kind"], r["port"]) for r in cfg.get("routes") or [] if r["kind"] in ("cf", "cfws")]


def check_cdn(state):
    host = state.get("cf_host")
    routes = [r for r in state.get("routes") or [] if r["kind"] in ("cf", "cfws")]
    if not host or not routes:
        state["cdn"] = {}
        return
    if not xray_running():                   # 内核没运行时测了也没意义，那边有单独的告警
        return
    x = state["cdn"] = test_cdn(host, routes)
    log("CDN 检测：" + (x["err"] or "，".join(f"{k} {'通 ' + str(v['ms']) + 'ms' if v['ok'] else v['err']}" for k, v in x["lines"].items())))


# ---------------- Globalping 额度 ----------------
def gp_hdr(tok=None):
    tok = GP_USE if tok is None else tok
    return {"authorization": "Bearer " + tok} if tok else {}


def gp_left(tok):
    """剩余可用探针数；token 无效或查不到返回 None"""
    st, b = http("GET", GP_LIMITS, headers=gp_hdr(tok), timeout=15)
    if tok:
        GP_STAT["bad"] = st == 401
    try:
        d = json.loads(b)
        return d["rateLimit"]["measurements"]["create"]["remaining"] + ((d.get("credits") or {}).get("remaining") or 0)
    except Exception:
        return None


def gp_pick(need):
    """选这一轮用的额度：先用 token，不够再用匿名额度。都不够返回 False。"""
    global GP_USE
    if GP_TOKEN:
        left = gp_left(GP_TOKEN)
        if not GP_STAT["bad"] and (left is None or left >= need):
            GP_USE = GP_TOKEN; GP_STAT["auth"] = True; GP_STAT["left"] = left
            return True
    left = gp_left("")
    GP_USE = ""; GP_STAT["auth"] = False; GP_STAT["left"] = left
    if left is None or left >= need:
        return True
    GP_STAT["low_at"] = int(time.time())
    return False


# ---------------- 被墙检测（Globalping） ----------------
def gp_start(target, port, locations):
    st, b = http("POST", GP, {"type": "ping", "target": target, "locations": locations,
                              "measurementOptions": {"protocol": "TCP", "port": port, "packets": 3}}, gp_hdr())
    return json.loads(b).get("id") if st in (200, 202) else None


def gp_start_https(target, port, locations, host):
    """直连握手测试：探针对直连端口发 HTTPS 请求。Reality 会把它转给目标站，
    能完成 TLS 握手说明服务器发回国内的数据也能到（只测 TCP 测不出回程被丢包）"""
    st, b = http("POST", GP, {"type": "http", "target": target, "locations": locations,
                              "measurementOptions": {"protocol": "HTTPS", "port": port,
                                                     "request": {"method": "HEAD", "host": host, "path": "/"}}}, gp_hdr())
    return json.loads(b).get("id") if st in (200, 202) else None


def gp_result(mid, kind="ping"):
    for _ in range(30):
        st, b = http("GET", f"{GP}/{mid}", headers=gp_hdr())
        if st == 200:
            d = json.loads(b)
            if d.get("status") == "finished":
                return d
        time.sleep(2)
    return None


# 国内三大运营商的主要 ASN；直连测试按运营商分别挑探针、分别统计
ISP = {4134: "电信", 4809: "电信", 4812: "电信", 4837: "联通", 9929: "联通", 17621: "联通", 17816: "联通",
       9808: "移动", 56040: "移动", 56041: "移动", 56044: "移动", 24400: "移动", 58453: "移动"}
CN_ISP = [{"asn": 4134, "limit": 4}, {"asn": 4837, "limit": 3}, {"asn": 9808, "limit": 3}]


def isp_stats(d):
    """按运营商统计：{"电信": [可达, 总数], ...}"""
    out = {}
    for r in (d or {}).get("results", []):
        x = r.get("result", {})
        if x.get("status") != "finished":
            continue
        k = ISP.get(r.get("probe", {}).get("asn"), "其他")
        e = out.setdefault(k, [0, 0])
        e[1] += 1
        st = x.get("stats") or {}
        if st.get("loss") is not None and st["loss"] < 100:
            e[0] += 1
    return out


TLS_MAX = 3000      # 握手超过 3 秒按不可用算（回程丢包时握手要重传好几次）


def https_stats(d):
    """直连握手测试结果：(握手成功, 能连上端口, 总数, {"电信": [握手成功, 总数], ...})"""
    ok = tcp = tot = 0
    isp = {}
    for r in (d or {}).get("results", []):
        x = r.get("result", {})
        if x.get("status") not in ("finished", "failed"):
            continue
        t = x.get("timings") or {}
        good = x.get("status") == "finished" and t.get("tls") is not None and t["tls"] <= TLS_MAX
        tot += 1
        ok += good
        tcp += t.get("tcp") is not None
        e = isp.setdefault(ISP.get(r.get("probe", {}).get("asn"), "其他"), [0, 0])
        e[0] += good
        e[1] += 1
    return ok, tcp, tot, isp


def ping_stats(d):
    ok = tot = 0
    for r in (d or {}).get("results", []):
        x = r.get("result", {})
        if x.get("status") != "finished":
            continue
        tot += 1
        s = x.get("stats") or {}
        if s.get("loss") is not None and s["loss"] < 100:
            ok += 1
    return ok, tot


def backup_port(state):
    return next((r["port"] for r in state.get("routes", []) if r["kind"] == "reality2"), None)


def check_cost(state):
    return CHECK_COST + (BAK_COST if backup_port(state) else 0)


def do_check(panel, token, state, ip):
    reality = next((r for r in state.get("routes", []) if r["kind"] == "reality"), None)
    if not ip or not reality:
        return True
    if not gp_pick(check_cost(state)):
        log(f"被墙检测：Globalping 额度不够，{GP_RETRY // 60} 分钟后再试")
        return False
    cn = CN_ISP
    intl = [{"magic": "HK", "limit": 2}, {"magic": "JP", "limit": 2}, {"magic": "SG", "limit": 2}, {"magic": "US", "limit": 2}]
    direct = [p for p in (reality["port"], backup_port(state)) if p]     # 主端口在前，面板按这个顺序显示
    ports = [22] + direct
    ctrl = gp_start("www.baidu.com", 443, [{"country": "CN", "limit": 10}])
    # 按运营商挑不到足够探针时，退回到不分运营商的国内探针
    sni = (state.get("keys", {}).get(str(reality.get("id"))) or {}).get("sni") or "www.intel.com"
    cn_start = lambda p: gp_start(ip, p, cn) or gp_start(ip, p, [{"country": "CN", "limit": 10}])
    # 直连端口在国内用握手测试（能测出“连得上但数据回不来”），22 端口和海外仍用 TCP 连接测试
    cn_tls = lambda p: gp_start_https(ip, p, cn, sni) or gp_start_https(ip, p, [{"country": "CN", "limit": 10}], sni)
    ids = {p: (cn_tls(p) if p in direct else cn_start(p), gp_start(ip, p, intl)) for p in ports}
    if not ctrl or not all(a and b for a, b in ids.values()):
        log(f"被墙检测：Globalping 拒绝了请求（可能额度用完），{GP_RETRY // 60} 分钟后再试")
        GP_STAT["low_at"] = int(time.time())
        return False
    c_ok, c_tot = ping_stats(gp_result(ctrl))
    results = []
    for p, (a, b) in ids.items():
        da = gp_result(a)
        in_ok, in_tot = ping_stats(gp_result(b))
        if p in direct:
            cn_ok, cn_tcp, cn_tot, isp = https_stats(da)
            results.append({"port": p, "cn_ok": cn_ok, "cn_tcp": cn_tcp, "cn_tot": cn_tot, "in_ok": in_ok, "in_tot": in_tot, "isp": isp})
        else:
            cn_ok, cn_tot = ping_stats(da)
            results.append({"port": p, "cn_ok": cn_ok, "cn_tot": cn_tot, "in_ok": in_ok, "in_tot": in_tot, "isp": isp_stats(da)})
    st, b = http("POST", panel + "/api/agent/check", {"results": results, "ctrl_ok": c_ok, "ctrl_tot": c_tot},
                 {"authorization": "Bearer " + token})
    v = json.loads(b).get("verdict") if st == 200 else f"上报失败 {st}"
    log("被墙检测：", " ".join(f"{x['port']}:国内{x['cn_ok']}/{x['cn_tot']}" + (f"(能连上{x['cn_tcp']})" if "cn_tcp" in x else "")
                            + f" 海外{x['in_ok']}/{x['in_tot']}" for x in results), "→", v)
    return True


# ---------------- Cloudflare IP 优选 ----------------
def rand_ip(cidr):
    base, bits = cidr.split("/")
    b = 0
    for x in base.split("."):
        b = b * 256 + int(x)
    while True:
        n = b + random.randrange(2 ** (32 - int(bits)))
        if n % 256 not in (0, 255):
            return ".".join(str((n >> s) & 255) for s in (24, 16, 8, 0))


def do_optimize(panel, token, state):
    """用 Globalping 国内三网探针测 CF IP（TCP 443 握手延迟）。
    免费额度每小时 250 次，所以每小时只测一小批：当前前 5 名 + 7 个新的，同一批用同一组探针。
    每个探针的延迟除以这批的中位数得到相对分，跨批累积，按平均相对分排名。"""
    host = state.get("cf_host")
    if not host:
        return True
    if not gp_pick(OPT_COST + check_cost(state)):       # 留出一轮被墙检测的额度
        log(f"优选：Globalping 额度不够，{GP_RETRY // 60} 分钟后再试")
        return False
    left = GP_STAT["left"]
    score = state.setdefault("cfscore", {})
    now_ = time.time()
    for ip in [k for k, v in score.items() if now_ - v["at"] > 3 * 86400]:
        del score[ip]
    top = rank_cf(score)[:5]
    n_new = 20 if left is not None and left >= 200 else OPT_NEW      # 额度充裕时多测一些
    pool = [ip for ip in state.get("pool") or [] if ip not in score]
    random.shuffle(pool)
    if len(pool) < n_new:            # 池里的都测过了，就重测最久没测的
        pool += sorted((ip for ip in score if ip not in top), key=lambda ip: score[ip]["at"])
    while len(pool) < n_new:
        pool.append(rand_ip(random.choice(CF_RANGES)))
    batch = top + [ip for ip in pool if ip not in top][:n_new]

    def start(ip, loc):
        st, b = http("POST", GP, {"type": "ping", "target": ip, "locations": loc,
                                  "measurementOptions": {"protocol": "TCP", "port": 443, "packets": 3}}, gp_hdr())
        return json.loads(b).get("id") if st in (200, 202) else None

    first = start(batch[0], [{"asn": a, "limit": 1} for a in (4134, 4837, 9808)]) or start(batch[0], [{"country": "CN", "limit": 3}])
    if not first:
        log(f"优选：Globalping 拒绝了请求，{GP_RETRY // 60} 分钟后再试")
        GP_STAT["low_at"] = int(time.time())
        return False
    ids = [(batch[0], first)] + [(ip, start(ip, first)) for ip in batch[1:]]   # 后面的复用第一批的探针
    time.sleep(8)
    res = {}                         # ip -> {探针: (延迟, 丢包率)}
    for ip, mid in ids:
        d = gp_result(mid) if mid else None
        for r in (d or {}).get("results", []):
            pr, x = r.get("probe", {}), r.get("result", {})
            k = f"{pr.get('asn')}-{pr.get('city')}"
            st_ = x.get("stats") or {}
            if x.get("status") == "finished" and st_.get("loss") is not None:
                res.setdefault(ip, {})[k] = (st_.get("avg"), st_["loss"] / 100)
    probes = {k for v in res.values() for k in v}
    if not probes:
        log("优选：这一批没有拿到结果")
        return True
    med = {}
    for k in probes:
        vals = sorted(v[k][0] for v in res.values() if k in v and v[k][0])
        med[k] = vals[len(vals) // 2] if vals else None
    for ip in batch:
        r = res.get(ip, {})
        rel, ms, loss = [], [], []
        for k in probes:
            avg, ls = r.get(k, (None, 1.0))
            loss.append(ls)
            if avg and med[k]:
                rel.append(avg / med[k]); ms.append(avg)
        e = score.setdefault(ip, {"r": [], "l": []})
        e["r"] = (e["r"] + [sum(rel) / len(rel) if rel else 9])[-6:]
        e["l"] = (e["l"] + [sum(loss) / len(loss)])[-6:]
        if ms:   # 每批探针不同，单次延迟波动很大：保留最近 6 次，显示中位数
            e["m"] = (e.get("m", []) + [round(sum(ms) / len(ms))])[-6:]
            e["ms"] = sorted(e["m"])[len(e["m"]) // 2]
        e["at"] = now_
    save(STATE, state)
    best = rank_cf(score)
    if not best:
        log("优选：还没有可用 IP")
        return True
    out = [{"ip": ip, "ms": score[ip].get("ms", 0)} for ip in best[:10]]
    st, _ = http("POST", panel + "/api/agent/cfips", {"list": out}, {"authorization": "Bearer " + token})
    log(f"优选：国内 {len(probes)} 个探针测了 {len(batch)} 个，累计 {len(score)} 个，前 5：" +
        "，".join(f"{x['ip']} {x['ms']}ms" for x in out[:5]) + f"，上报 {st}")
    return True


def rank_cf(score):
    ok = [ip for ip, v in score.items() if v.get("ms") and sum(v["l"]) / len(v["l"]) < 0.34]
    # 只测过一次的排在多次测量的后面（一次的结果可能是探针碰巧近）
    return sorted(ok, key=lambda ip: (len(score[ip]["r"]) < 2, sum(score[ip]["r"]) / len(score[ip]["r"])))


# ---------------- 优选候选池 ----------------
def cf_ip_ok(ip, host):
    """从 VPS 连这个 CF IP，用我们的域名做 SNI 取 /cdn-cgi/trace：能回 h=域名 说明这个 IP 能给我们的域名服务"""
    try:
        with socket.create_connection((ip, 443), timeout=3) as raw:
            with ssl.create_default_context().wrap_socket(raw, server_hostname=host) as t:
                t.settimeout(3)
                t.sendall(f"GET /cdn-cgi/trace HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n".encode())
                buf = b""
                while len(buf) < 4096:
                    d = t.recv(2048)
                    if not d:
                        break
                    buf += d
                return ("h=" + host).encode() in buf
    except Exception:
        return False


def build_pool(panel, token, state):
    """按网段均匀抽样再验证：每个 CF 网段都抽 90 个（不同 /24），各运营商快的网段都有代表；每段最多留 45 个"""
    host = state.get("cf_host")
    if not host:
        return
    cands = {}
    for cidr in CF_RANGES:
        nblk = 2 ** max(0, 24 - int(cidr.split("/")[1]))   # 这个网段有多少个 /24
        seen, blks = set(), set()
        while len(seen) < 90:
            ip = rand_ip(cidr)
            blk = ip.rsplit(".", 1)[0]
            if blk not in blks or len(blks) >= min(nblk, 90):   # 先每个 /24 各一个，/24 用完了再随便抽
                seen.add(ip); blks.add(blk)
        cands[cidr] = list(seen)
    flat = [(c, ip) for c, ips in cands.items() for ip in ips]
    with concurrent.futures.ThreadPoolExecutor(max_workers=48) as ex:
        oks = list(ex.map(lambda x: cf_ip_ok(x[1], host), flat))
    good = {}
    for (c, ip), ok in zip(flat, oks):
        if ok and len(good.setdefault(c, [])) < 45:
            good[c].append(ip)
    out = [ip for ips in good.values() for ip in ips]
    if len(out) >= 20:
        state["pool"] = out
        save(STATE, state)
    log(f"候选池：验证 {len(flat)} 个，可用 {len(out)} 个（" + "，".join(f"{c} {len(v)}" for c, v in good.items()) + "）")


# ---------------- 主循环 ----------------
# ---------------- 服务器资源 ----------------
METRICS = {"hist": [], "static": {}}   # 每 10 秒一个样本，保留最近 90 个（15 分钟），随心跳报给面板
METRIC_EVERY = 10


def _read(path):
    with open(path) as f:
        return f.read()


def default_iface():
    """默认路由所在网卡（不算 docker 等虚拟网卡，避免流量重复计算）"""
    for line in _read("/proc/net/route").splitlines()[1:]:
        f = line.split()
        if len(f) > 1 and f[1] == "00000000":
            return f[0]
    return ""


def read_counters():
    cpu = [int(x) for x in _read("/proc/stat").splitlines()[0].split()[1:]]
    idle, total = cpu[3] + (cpu[4] if len(cpu) > 4 else 0), sum(cpu)
    rx = tx = 0
    want = default_iface()
    for line in _read("/proc/net/dev").splitlines()[2:]:
        name, _, rest = line.partition(":")
        if name.strip() == want:
            v = rest.split()
            rx, tx = int(v[0]), int(v[8])
    return idle, total, rx, tx


def read_gauges():
    mi = {l.split(":")[0]: int(l.split()[1]) * 1024 for l in _read("/proc/meminfo").splitlines() if l.split()[1:2] and l.split()[1].isdigit()}
    sock = " ".join(_read("/proc/net/sockstat").split("\n") + _read("/proc/net/sockstat6").split("\n"))
    tcp = sum(int(x) for x in re.findall(r"TCP6?: inuse (\d+)", sock))
    udp = sum(int(x) for x in re.findall(r"UDP6?: inuse (\d+)", sock))
    du = shutil.disk_usage("/")
    return {"mem_total": mi.get("MemTotal", 0), "mem_used": mi.get("MemTotal", 0) - mi.get("MemAvailable", 0),
            "swap_total": mi.get("SwapTotal", 0), "swap_used": mi.get("SwapTotal", 0) - mi.get("SwapFree", 0),
            "disk_total": du.total, "disk_used": du.used, "tcp": tcp, "udp": udp}


def sampler():
    prev = None
    model = ""
    try:
        model = next((l.split(":", 1)[1].strip() for l in _read("/proc/cpuinfo").splitlines() if l.startswith("model name")), "")
    except Exception:
        pass
    while True:
        try:
            now_, c = time.time(), read_counters()
            g = read_gauges()
            if prev:
                dt = max(now_ - prev[0], 1)
                d_idle, d_total = c[0] - prev[1][0], c[1] - prev[1][1]
                pct = lambda u, t: round(u / t * 100, 1) if t else 0
                METRICS["hist"] = (METRICS["hist"] + [{
                    "t": int(now_), "cpu": pct(d_total - d_idle, d_total),
                    "mem": pct(g["mem_used"], g["mem_total"]), "swap": pct(g["swap_used"], g["swap_total"]), "disk": pct(g["disk_used"], g["disk_total"]),
                    "rx": max(0, int((c[2] - prev[1][2]) / dt)), "tx": max(0, int((c[3] - prev[1][3]) / dt)), "tcp": g["tcp"], "udp": g["udp"],
                }])[-90:]
            load = os.getloadavg()
            METRICS["static"] = {**g, "cores": os.cpu_count() or 0, "model": model[:60], "load": [round(x, 2) for x in load],
                                 "uptime": int(float(_read("/proc/uptime").split()[0]))}
            prev = (now_, c)
        except Exception as e:
            log("资源采集出错：", e)
        time.sleep(METRIC_EVERY)


WAKE = threading.Event()      # 面板有新指令时由长轮询线程唤醒主循环，不用等满一次心跳


def waiter(panel, token):
    """长轮询：面板有新指令（或配置版本变了）就立刻返回，唤醒主循环。老面板没有这个接口时退回到只靠心跳"""
    while True:
        st, b = http("POST", panel + "/api/agent/wait", {}, {"authorization": "Bearer " + token}, timeout=45)
        if st == 200:
            try:
                if json.loads(b).get("wake"):
                    WAKE.set()
            except Exception:
                time.sleep(5)
        else:
            time.sleep(300 if st == 404 else 15)


def mask_conf(conf):
    """配置给面板查看前把密钥打码：Reality 私钥、Shadowsocks 密码、用户 UUID 只留前 8 位"""
    def walk(x):
        if isinstance(x, dict):
            return {k: (v[:8] + "…" if isinstance(v, str) and k in ("privateKey", "password", "id", "pass") and len(v) > 8 else walk(v)) for k, v in x.items()}
        if isinstance(x, list):
            return [walk(v) for v in x]
        return x
    return walk(conf)


def upload_diag(panel, token):
    """把最近的 Xray 日志、Agent 日志和当前 Xray 配置（已打码）传给面板"""
    j = lambda unit, n: sh("journalctl", "-u", unit, "-n", str(n), "--no-pager", "-o", "short-iso").stdout[-30000:]
    try:
        conf = json.dumps(mask_conf(load(XRAY_CONF, {})), ensure_ascii=False, indent=2)[-40000:]
    except Exception as e:
        conf = f"读取失败：{e}"
    st, _ = http("POST", panel + "/api/agent/diag", {"xray": j(XRAY_UNIT, 150), "agent": j("nodepilot-agent", 100), "config": conf},
                 {"authorization": "Bearer " + token})
    log("已上传日志和配置" if st == 200 else f"上传日志失败 {st}")


def main():
    global GP_TOKEN
    conf = load(CONF, None)
    if not conf or not conf.get("panel") or not conf.get("token"):
        sys.exit(f"缺少配置 {CONF}")
    panel, token = conf["panel"].rstrip("/"), conf["token"]
    os.makedirs(STATE_DIR, mode=0o700, exist_ok=True)
    state = load(STATE, {"applied_version": 0, "keys": {}})
    state.setdefault("keys", {})
    if state.get("agent_version") != VERSION:      # agent 升级后，用新版逻辑重新生成一次 xray 配置
        state["applied_version"] = 0
        state["agent_version"] = VERSION
    ip, ip_at = "", 0
    err = None
    next_check = time.time() + 120
    next_opt = time.time() + 180
    next_pool = time.time() + 60
    next_traffic = time.time() + TRAFFIC_EVERY
    next_target = time.time() + 90
    next_land = time.time() + 20
    next_scan = 0 if not state.get("targets", {}).get("candidates") else time.time() + SCAN_EVERY
    log(f"NodePilot agent {VERSION} 启动，面板 {panel}")
    threading.Thread(target=waiter, args=(panel, token), daemon=True).start()
    threading.Thread(target=sampler, daemon=True).start()

    while True:
        try:
            if time.time() - ip_at > 300 or not ip:          # 每 5 分钟查一次公网 IP，手动换 IP 后能很快识别
                ip, ip_at = public_ip() or ip, time.time()
                state["public_ip"] = ip
            ips = {}
            if xray_running():
                try:
                    ips = online_ips()
                    collect_traffic()                       # 放在心跳前面，在线状态不用多等一轮
                except Exception as e:
                    log("读取流量失败：", e)
            hello = {
                "active": active_users(), "ips": ips,
                "agent_version": VERSION, "xray_version": xray_version(), "xray_running": xray_running(), "xray_stopped": bool(state.get("xray_stopped")),
                "metrics": {"static": METRICS["static"], "hist": [[x["t"], x["cpu"], x["mem"], x["swap"], x["disk"], x["rx"], x["tx"], x["tcp"], x["udp"]] for x in METRICS["hist"]]},
                "public_ip": ip, "applied_version": state.get("applied_version", 0), "busy_ports": busy_ports(),
                "keys": {k: {kk: vv for kk, vv in v.items() if kk != "priv"} for k, v in state["keys"].items()},
                "want_config": not state.get("routes"), "error": err,
                "gp": {"auth": GP_STAT["auth"], "bad": GP_STAT["bad"], "low_at": GP_STAT["low_at"]}, "lands": state.get("lands") or {}, "relays": state.get("relays") or {}, "cdn": state.get("cdn") or {},
                "targets": dict(state.get("targets", {}),
                                candidates=[{kk: c[kk] for kk in ("host", "ok", "ms", "why")} for c in state.get("targets", {}).get("candidates", [])][:25]),
            }
            st, b = http("POST", panel + "/api/agent/hello", hello, {"authorization": "Bearer " + token})
            if st == 401:
                log("面板拒绝了令牌（可能已被重置），60 秒后重试")
                time.sleep(60)
                continue
            if st != 200:
                raise RuntimeError(f"连接面板失败：{st} {b[:200]!r}")
            resp = json.loads(b)
            if (resp.get("gp_token") or "") != GP_TOKEN:
                GP_TOKEN = resp.get("gp_token") or ""
                GP_STAT["bad"] = False
            if resp.get("config"):
                try:
                    old = state.get("last_cfg") or {}
                    if (resp["config"].get("lands") or []) != (old.get("lands") or []) or \
                            (resp["config"].get("relay_checks") or []) != (old.get("relay_checks") or []) or cdn_key(resp["config"]) != cdn_key(old):
                        next_land = time.time() + 5          # 落地、CDN 有变化：xray 重启后马上测一次
                    apply(resp["config"], state)
                    err = None
                    # 应用后立刻再报一次，把新生成的 Reality 公钥送回面板
                    continue
                except Exception as e:
                    err = f"应用配置失败：{e}"
                    log(err)
            elif state.get("routes") and not xray_running() and not state.get("xray_stopped"):
                sh("systemctl", "restart", XRAY_UNIT)
            acts = resp.get("actions") or []
            if "check" in acts:
                next_check = 0
            if "optimize" in acts:
                next_opt = 0
            if "test_lands" in acts or "test_relays" in acts or "test_cdn" in acts:
                next_land = 0
            if time.time() >= next_land and state.get("last_cfg"):
                next_land = time.time() + LAND_EVERY
                check_lands(state)
                check_relays(state)
                check_cdn(state)
                WAKE.set()                                  # 马上再报一次，面板不用等下个心跳
            if "upgrade" in acts:
                upgrade(panel)
            err = xray_control(acts, state, err)
            if "diag" in acts:
                upload_diag(panel, token)
            if "refresh_ip" in acts:
                ip_at = 0                                   # 下一轮立刻重新获取公网 IP
            force = next((a[7:] for a in acts if isinstance(a, str) and a.startswith("target:")), None)
            if "scan_targets" in acts and os.path.exists(XRAY):
                scan_targets(state); save(STATE, state); next_scan = time.time() + SCAN_EVERY
            if (force or time.time() >= next_target) and state.get("last_cfg") and os.path.exists(XRAY):
                next_target = time.time() + TARGET_EVERY
                if check_targets(state, force):
                    apply(state["last_cfg"], state)          # 换了伪装站点：重建 xray 配置，下次心跳把新 SNI 报给面板
                save(STATE, state)
            if time.time() >= next_scan and os.path.exists(XRAY) and state.get("last_cfg"):
                next_scan = time.time() + SCAN_EVERY
                scan_targets(state); save(STATE, state)
            if time.time() >= next_traffic:
                next_traffic = time.time() + TRAFFIC_EVERY
                report_traffic(panel, token)
            if time.time() >= next_check:
                next_check = time.time() + (CHECK_EVERY if do_check(panel, token, state, ip) else GP_RETRY)
            if time.time() >= next_pool and state.get("cf_host"):
                next_pool = time.time() + POOL_EVERY
                build_pool(panel, token, state)
            if time.time() >= next_opt:
                next_opt = time.time() + (OPT_EVERY if do_optimize(panel, token, state) else GP_RETRY)
        except Exception as e:
            err = str(e)[:300]
            log("出错：", err)
        WAKE.wait(HELLO_EVERY)
        WAKE.clear()


if __name__ == "__main__":
    main()
