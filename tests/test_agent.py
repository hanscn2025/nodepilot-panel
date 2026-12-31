"""agent 单元测试：生成 Xray 配置、流量计数、CF 优选排序。不需要 root、Xray 或网络。
运行：python3 -m unittest discover -s tests
设置 XRAY_BIN=/path/to/xray 时，额外用真实 Xray 校验生成的配置（xray run -test）。"""
import importlib.util, json, os, shutil, socket, subprocess, sys, tempfile, threading, unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
spec = importlib.util.spec_from_file_location("agent", os.path.join(ROOT, "agent", "agent.py"))
agent = importlib.util.module_from_spec(spec)
spec.loader.exec_module(agent)

CFG = {
    "version": 7, "cf_host": "n1.example.com", "target_extra": [],
    "routes": [
        {"id": 1, "kind": "reality", "port": 38296, "params": {"sid": "abcd1234"}},
        {"id": 2, "kind": "cf", "port": 2053, "params": {"path": "/x1"}},
        {"id": 3, "kind": "hy2", "port": 51467, "params": {"sni": "www.bing.com"}},
        {"id": 4, "kind": "cfws", "port": 2083, "params": {"path": "/w1"}},
        {"id": 5, "kind": "ss", "port": 33157, "params": {"method": "2022-blake3-aes-128-gcm", "key": "AAAAAAAAAAAAAAAAAAAAAA=="}},
    ],
    "users": [
        {"id": 1, "name": "a", "uuid": "11111111-1111-4111-8111-111111111111"},
        {"id": 3, "name": "b", "uuid": "33333333-3333-4333-8333-333333333333"},
        {"id": 1, "name": "a", "uuid": "44444444-4444-4444-8444-444444444444", "lid": 9},   # a 经出口代理 9 的派生用户
    ],
    "lands": [{"id": 9, "host": "1.2.3.4", "port": 1080, "user": "u", "pass": "p"}],
    "relays_in": [{"id": 6, "port": 40001, "dest": "203.0.113.20", "dport": 41000}],
    "relay_checks": [],
}


def build(cfg=CFG, state=None):
    state = state if state is not None else {"keys": {}}
    with mock.patch.object(agent, "gen_x25519", return_value=("PRIV", "PUB")), \
         mock.patch.object(agent, "pick_sni", return_value="www.microsoft.com"), \
         mock.patch.object(agent, "ensure_cert"), \
         mock.patch.object(agent, "ensure_hy2_cert", return_value="AA:BB"):
        return agent.build(cfg, state), state


class BuildTest(unittest.TestCase):
    def test_inbounds(self):
        c, _ = build()
        by = {i["tag"]: i for i in c["inbounds"]}
        self.assertEqual(set(by), {"reality-1", "cf-2", "hy2-3", "cfws-4", "ss-5", "relay-6"})
        self.assertEqual(by["reality-1"]["port"], 38296)
        self.assertEqual(by["cf-2"]["streamSettings"]["network"], "xhttp")
        self.assertEqual(by["cfws-4"]["streamSettings"]["network"], "ws")
        self.assertEqual(by["hy2-3"]["protocol"], "hysteria")

    def test_reality(self):
        c, state = build()
        r = next(i for i in c["inbounds"] if i["tag"] == "reality-1")
        rs = r["streamSettings"]["realitySettings"]
        self.assertEqual(rs["privateKey"], "PRIV")
        self.assertEqual(rs["serverNames"], ["www.microsoft.com"])
        self.assertEqual(rs["dest"], "www.microsoft.com:443")
        self.assertEqual(rs["shortIds"], ["abcd1234"])
        self.assertTrue(all(cl["flow"] == "xtls-rprx-vision" for cl in r["settings"]["clients"]))
        self.assertEqual(state["keys"]["1"]["pbk"], "PUB", "公钥要记下来报给面板")

    def test_reuses_existing_key(self):
        state = {"keys": {"1": {"priv": "OLD", "pbk": "OLDPUB", "sni": "www.apple.com"}}}
        c, _ = build(state=state)
        rs = next(i for i in c["inbounds"] if i["tag"] == "reality-1")["streamSettings"]["realitySettings"]
        self.assertEqual((rs["privateKey"], rs["serverNames"][0]), ("OLD", "www.apple.com"), "已有密钥不能重新生成，否则用户全部掉线")

    def test_backup_port_shares_key(self):
        bak = {"id": 7, "kind": "reality2", "port": 45555, "params": {"sid": "ffff0000"}}
        c, state = build({**CFG, "routes": [bak] + CFG["routes"]})
        by = {i["tag"]: i for i in c["inbounds"]}
        a, b = by["reality-1"], by["reality-7"]
        ra, rb = a["streamSettings"]["realitySettings"], b["streamSettings"]["realitySettings"]
        self.assertEqual((b["port"], rb["shortIds"]), (45555, ["ffff0000"]))
        self.assertEqual((ra["privateKey"], ra["serverNames"]), (rb["privateKey"], rb["serverNames"]))
        self.assertEqual(a["settings"], b["settings"])
        self.assertEqual(state["keys"]["7"], {"pbk": "PUB", "sni": "www.microsoft.com"}, "不带 priv，目标站检查不会查两遍")
        state["keys"]["1"]["sni"] = "www.apple.com"      # 换目标站后两个端口一起换
        c, state = build({**CFG, "routes": CFG["routes"] + [bak]}, state)
        self.assertEqual({i["streamSettings"]["realitySettings"]["serverNames"][0] for i in c["inbounds"] if i["tag"].startswith("reality")}, {"www.apple.com"})
        self.assertEqual(state["keys"]["7"]["sni"], "www.apple.com")
        c, _ = build({**CFG, "routes": [bak]})
        self.assertNotIn("reality-7", {i["tag"] for i in c["inbounds"]}, "主端口没开就不单独建")

    def test_check_covers_both_ports(self):
        sent, tls = [], []
        def run(routes):
            sent.clear(); tls.clear()
            with mock.patch.object(agent, "gp_pick", side_effect=lambda n: sent.append(n) or True), \
                 mock.patch.object(agent, "gp_start", side_effect=lambda ip, p, loc: "x"), \
                 mock.patch.object(agent, "gp_start_https", side_effect=lambda ip, p, loc, sni: tls.append((p, sni)) or "x"), \
                 mock.patch.object(agent, "gp_result", return_value=[]), \
                 mock.patch.object(agent, "http", side_effect=lambda m, u, b, h: sent.append(b) or (200, '{"verdict":"ok"}')):
                self.assertTrue(agent.do_check("https://p", "t", {"routes": routes, "keys": {"1": {"sni": "a.com"}}}, "1.2.3.4"))
            return sent[0], [x["port"] for x in sent[1]["results"]], list(tls)
        main, bak = {"id": 1, "kind": "reality", "port": 443}, {"id": 7, "kind": "reality2", "port": 45555}
        self.assertEqual(run([main]), (agent.CHECK_COST, [22, 443], [(443, "a.com")]))
        self.assertEqual(run([bak, main]), (agent.CHECK_COST + agent.BAK_COST, [22, 443, 45555], [(443, "a.com"), (45555, "a.com")]))

    def test_users_and_emails(self):
        c, _ = build()
        emails = [cl["email"] for cl in next(i for i in c["inbounds"] if i["tag"] == "reality-1")["settings"]["clients"]]
        self.assertEqual(emails, ["u1", "u3", "u1-l9"], "流量按 email 记到用户，出口代理的派生用户带 -l")

    def test_landing_routing(self):
        c, _ = build()
        out = next(o for o in c["outbounds"] if o["tag"] == "land-9")
        self.assertEqual(out["settings"], {"address": "1.2.3.4", "port": 1080, "user": "u", "pass": "p"})
        rule = next(r for r in c["routing"]["rules"] if r.get("outboundTag") == "land-9")
        self.assertEqual(rule["user"], ["u1-l9"])

    def test_ss_and_relay(self):
        c, _ = build()
        ss = next(i for i in c["inbounds"] if i["tag"] == "ss-5")
        self.assertEqual(ss["protocol"], "shadowsocks")
        self.assertEqual(ss["settings"], {"method": "2022-blake3-aes-128-gcm", "password": "AAAAAAAAAAAAAAAAAAAAAA==", "network": "tcp,udp"})
        rl = next(i for i in c["inbounds"] if i["tag"] == "relay-6")
        self.assertEqual(rl["protocol"], "dokodemo-door")
        self.assertEqual(rl["settings"], {"address": "203.0.113.20", "port": 41000, "network": "tcp"})
        direct = {t for r in c["routing"]["rules"] if r.get("outboundTag") == "direct" for t in r.get("inboundTag", [])}
        self.assertEqual(direct, {"ss-5", "relay-6"})

    def test_safety_rules_first(self):
        c, _ = build()
        rules = c["routing"]["rules"]
        self.assertEqual(rules[0], {"type": "field", "ip": ["geoip:private"], "outboundTag": "block"}, "不能经代理访问 VPS 内网")
        self.assertEqual(rules[1]["outboundTag"], "block")
        self.assertEqual(c["api"]["listen"], "127.0.0.1:10885", "统计接口只能监听本机")

    def test_unknown_kind_ignored(self):
        cfg = dict(CFG, routes=CFG["routes"] + [{"id": 99, "kind": "socks", "port": 1, "params": {}}])
        c, _ = build(cfg)
        self.assertNotIn("socks-99", [i["tag"] for i in c["inbounds"]])

    @unittest.skipUnless(os.environ.get("XRAY_BIN"), "设置 XRAY_BIN 后用真实 Xray 校验")
    def test_real_xray_accepts(self):
        state = {"keys": {}}
        with tempfile.TemporaryDirectory() as d:
            cert, key = os.path.join(d, "c.crt"), os.path.join(d, "c.key")
            subprocess.run(["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
                            "-days", "1", "-subj", "/CN=t", "-keyout", key, "-out", cert], check=True, capture_output=True)
            out = subprocess.run([os.environ["XRAY_BIN"], "x25519"], capture_output=True, text=True).stdout
            priv = [l.split(":", 1)[1].strip() for l in out.splitlines() if "rivate" in l][0]
            state["keys"]["1"] = {"priv": priv, "pbk": "x", "sni": "www.microsoft.com"}
            with mock.patch.multiple(agent, CERT=cert, KEY=key, HY_CERT=cert, HY_KEY=key):
                c, _ = build(state=state)
            p = os.path.join(d, "x.json")
            json.dump(c, open(p, "w"))
            r = subprocess.run([os.environ["XRAY_BIN"], "run", "-test", "-c", p], capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stdout + r.stderr)


class ApplyTest(unittest.TestCase):
    def test_restart_only_when_changed(self):
        d = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, d)
        running, calls, fail, added = [True], [], [False], [0]
        def sh(*a, **k):
            if a[:2] == ("systemctl", "restart"):
                calls.append(a); running[0] = not fail[0]
            if a[1:3] == ("api", "adu"):
                with open(a[-1]) as f: n = sum(len(i["settings"]["clients"]) for i in json.load(f)["inbounds"])
                added[0] += n
                return mock.Mock(returncode=0, stdout=f"Added {0 if fail[0] else n} user(s) in total.", stderr="")
            return mock.Mock(returncode=0, stdout="", stderr="")
        state = {"keys": {}}
        def go(cfg=CFG):
            calls.clear(); added[0] = 0
            with mock.patch.multiple(agent, STATE_DIR=d, XRAY_CONF=f"{d}/x.json", XRAY_CONF_NEW=f"{d}/n.json", STATE=f"{d}/s.json", CERT=f"{d}/c", HY_CERT=f"{d}/h",
                                     ensure_xray=mock.DEFAULT, for_xray=mock.DEFAULT, collect_traffic=mock.DEFAULT, open_firewall=mock.DEFAULT, sh=sh,
                                     xray_running=lambda: running[0], gen_x25519=lambda: ("PRIV", "PUB"), pick_sni=lambda s: "www.microsoft.com",
                                     ensure_cert=mock.DEFAULT, ensure_hy2_cert=lambda s: "AA"), mock.patch.object(agent.time, "sleep"):
                agent.apply({"version": 1, **cfg}, state)
            return len(calls)
        self.assertEqual(go(), 1, "第一次要重启")
        self.assertEqual(go({**CFG, "version": 2}), 0, "只有版本号变了，不重启")
        self.assertEqual(state["applied_version"], 2)
        self.assertEqual(go({**CFG, "users": CFG["users"][:1]}), 1, "用户变了要重启")
        running[0] = False
        self.assertEqual(go({**CFG, "users": CFG["users"][:1]}), 1, "没在运行就要拉起来")
        with open(f"{d}/h", "w") as f: f.write("new cert")
        self.assertEqual(go({**CFG, "users": CFG["users"][:1]}), 1, "证书换了要重启")
        fail[0] = True
        with self.assertRaises(RuntimeError): go()
        fail[0], running[0] = False, True
        self.assertEqual(go(), 1, "上次没重启成功，不能当作已生效")
        state["xray_stopped"], running[0] = True, False
        self.assertEqual(go({**CFG, "users": []}), 0, "手动停止的不启动")
        state.pop("xray_stopped"); running[0] = True
        self.assertEqual(go({**CFG, "users": []}), 1)

        # 只多了用户：直接加，不重启；减少用户、换 UUID、同时改了别的都要重启
        one, two = CFG["users"][:1], CFG["users"][:2]
        self.assertEqual(go({**CFG, "users": one}), 1, "原来没有用户的入站不热加")
        self.assertEqual((go({**CFG, "users": two}), added[0]), (0, 4), "reality / cf / hy2 / cfws 四个入站各加一个")
        with open(f"{d}/x.json") as f: self.assertIn(two[1]["uuid"], f.read(), "配置文件也要更新，内核自己重启后还在")
        self.assertFalse(os.path.exists(f"{d}/adduser.json"), "临时文件要删掉")
        self.assertEqual(go({**CFG, "users": two}), 0)
        self.assertEqual((go({**CFG, "users": one}), added[0]), (1, 0), "停用的人要马上断开")
        self.assertEqual((go({**CFG, "users": [{**one[0], "uuid": "x"}]}), added[0]), (1, 0))
        go({**CFG, "users": one})
        self.assertEqual((go({**CFG, "users": two, "routes": CFG["routes"][:2]}), added[0]), (1, 0))
        go({**CFG, "users": one}); fail[0] = True
        with self.assertRaises(RuntimeError): go({**CFG, "users": two})
        self.assertEqual(len(calls), 1, "没加成功就退回重启")
        fail[0], running[0] = False, True
        go({**CFG, "users": one})
        self.assertEqual(go(), 1, "出口代理的派生用户还要改路由，重启")


class InstallTest(unittest.TestCase):
    @unittest.skipUnless(shutil.which("bash"), "没有 bash")
    def test_xray_restarted_only_when_unit_changes(self):
        """截出安装脚本里写服务文件和重启的部分，换成临时目录、假 systemctl 来跑"""
        with open(os.path.join(ROOT, "agent", "install.sh")) as f: s = f.read()
        part = s[s.index("XRAY_UNIT_OLD="):s.index("systemctl enable --now nodepilot-agent")]
        with tempfile.TemporaryDirectory() as d:
            part = "set -euo pipefail\nsystemctl() { echo \"$*\"; }\n" + part.replace("/etc/systemd/system", d) + "\necho done\n"
            def run():
                out = subprocess.run(["bash", "-c", part], capture_output=True, text=True).stdout
                self.assertIn("done", out); return "restart nodepilot-xray" in out
            self.assertTrue(run()); self.assertFalse(run(), "服务文件没变，不重启")
            with open(f"{d}/nodepilot-xray.service", "a") as f: f.write("# 旧版本\n")
            self.assertTrue(run())


class ProxyTest(unittest.TestCase):
    def test_http_outbound(self):
        l = {"id": 9, "host": "1.2.3.4", "port": 8080, "user": "u", "pass": "p"}
        out = lambda **k: next(o for o in build({**CFG, "lands": [{**l, **k}]})[0]["outbounds"] if o["tag"] == "land-9")
        self.assertEqual((out(proto="http")["protocol"], out(proto="socks")["protocol"], out()["protocol"]), ("http", "socks", "socks"))
        self.assertEqual(out(proto="http")["settings"]["user"], "u")

    def real(self, reply, **k):
        """起一个假代理，用真实 curl 连，看报的原因对不对。reply：依次对每次收到的数据回什么，回完断开"""
        srv = socket.create_server(("127.0.0.1", 0))
        def run():
            c, _ = srv.accept()
            with c:
                for r in reply:
                    c.recv(4096); c.sendall(r)
        t = threading.Thread(target=run, daemon=True); t.start()
        r = agent.test_land({"host": "127.0.0.1", "port": srv.getsockname()[1], "user": "u", "pass": "p", **k})
        t.join(5); srv.close()
        self.assertFalse(r["ok"])
        return r["err"]

    @unittest.skipUnless(shutil.which("curl"), "没有 curl")
    def test_reasons(self):
        self.assertEqual(self.real([b"\x05\x02", b"\x01\x01"]), "用户名或密码错误")
        self.assertIn("IP 白名单", self.real([b"\x05\xff"]))
        self.assertEqual(self.real([b"\x05\xff"], user=""), "代理需要用户名和密码")
        self.assertIn("http://", self.real([b"HTTP/1.1 400 Bad Request\r\n\r\n"]))
        self.assertEqual(self.real([b"\x05\x00", b"\x05\x02\x00\x01\x00\x00\x00\x00\x00\x00"]), "代理拒绝了连接")
        self.assertEqual(self.real([b"HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n"], proto="http"), "用户名或密码错误")
        self.assertEqual(self.real([b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n"], proto="http"), "代理拒绝了连接")
        self.assertIn("协议可能选错了", self.real([b""], proto="http"))


class TargetTest(unittest.TestCase):
    def go(self, state, compat=("b.com",), force=None, ok=lambda h: True):
        """compat：换过去后旧订阅还能用的站点"""
        with mock.patch.object(agent, "REALITY_SNI", ["www.apple.com", "a.com", "b.com"]), mock.patch.object(agent, "save"), \
             mock.patch.object(agent, "probe_target", side_effect=lambda h: {"host": h, "ok": ok(h), "ms": {"www.apple.com": 1, "a.com": 2}.get(h, 3), "why": "" if ok(h) else "握手失败"}), \
             mock.patch.object(agent, "real_test", side_effect=lambda h, sni=None: not sni or h in compat):
            return agent.check_targets(state, force)

    def key(self, sni):
        return {"keys": {"1": {"priv": "P", "pbk": "B", "sni": sni}, "7": {"pbk": "B", "sni": sni}}}

    def test_risky_list(self):
        for h in ("www.microsoft.com", "swdist.apple.com", "www.icloud.com", "x.ru", "a.cn"): self.assertTrue(agent.risky_sni(h))
        self.assertFalse([h for h in agent.REALITY_SNI if agent.risky_sni(h)])

    def test_risky_switched_once_and_keeps_old(self):
        st = self.key("www.microsoft.com")
        self.assertTrue(self.go(st))
        k = st["keys"]["1"]
        self.assertEqual((k["sni"], k["old"]), ("b.com", "www.microsoft.com"), "跳过苹果和旧订阅用不了的 a.com")
        self.assertTrue(st["targets"]["last_switch"]["keep"])
        c, _ = build(state=st)
        rs = next(i for i in c["inbounds"] if i["tag"] == "reality-1")["streamSettings"]["realitySettings"]
        self.assertEqual((rs["dest"], rs["serverNames"]), ("b.com:443", ["b.com", "www.microsoft.com"]))
        self.assertFalse(self.go(st), "不会反复换")
        k["old_until"] = 1
        self.assertTrue(self.go(st)); self.assertNotIn("old", k, "到期后不再接受旧站点名")
        self.assertTrue(self.go(st, force="www.microsoft.com"))
        self.assertFalse(self.go(st)); self.assertEqual(k["sni"], "www.microsoft.com", "手动选的不再自动换掉")

    def test_no_compatible_site(self):
        st = self.key("www.microsoft.com")
        self.assertTrue(self.go(st, compat=()))
        self.assertEqual(st["keys"]["1"]["sni"], "a.com"); self.assertNotIn("old", st["keys"]["1"])
        self.assertFalse(st["targets"]["last_switch"]["keep"])

    def test_normal_site_untouched_until_fails(self):
        st = self.key("c.com")
        self.assertFalse(self.go(st)); self.assertEqual(st["keys"]["1"]["sni"], "c.com")
        bad = lambda h: h != "c.com"
        self.assertEqual([self.go(st, ok=bad) for _ in range(3)], [False, False, True])
        self.assertEqual(st["keys"]["1"]["sni"], "b.com")


class TrafficTest(unittest.TestCase):
    def setUp(self):
        fd, self.tmp = tempfile.mkstemp(suffix=".json")
        os.close(fd)
        self.p = mock.patch.object(agent, "TRAFFIC_FILE", self.tmp)
        self.p.start()
        agent.PENDING.clear()

    def tearDown(self):
        self.p.stop()
        agent.PENDING.clear()
        os.remove(self.tmp)

    def read(self):
        with open(self.tmp) as f:
            return json.load(f)

    def stats(self, items):
        out = json.dumps({"stat": [{"name": n, "value": v} for n, v in items]})
        return mock.patch.object(agent, "sh", return_value=subprocess.CompletedProcess([], 0, out, ""))

    def test_collect_and_persist(self):
        with self.stats([("user>>>u1>>>traffic>>>uplink", 100), ("user>>>u1>>>traffic>>>downlink", 900),
                         ("user>>>u1-l9>>>traffic>>>downlink", 50), ("inbound>>>ss-5>>>traffic>>>uplink", 7),
                         ("inbound>>>relay-6>>>traffic>>>downlink", 3), ("inbound>>>reality-1>>>traffic>>>downlink", 999),
                         ("user>>>u3>>>traffic>>>uplink", 0)]):
            agent.collect_traffic()
            agent.collect_traffic()   # 每分钟一次，累加
        self.assertEqual(agent.PENDING, {"1": {"up": 200, "down": 1900}, "0": {"up": 14, "down": 6}},
                         "出口代理的派生用户算回本人；SS/转发记到节点；Reality 入站总量不重复计；0 不记")
        self.assertEqual(self.read(), agent.PENDING, "落盘，重启不丢")
        self.assertEqual(agent.load_pending(), agent.PENDING)

    def test_active_users(self):
        agent.ACTIVE.clear()
        with self.stats([("user>>>u1>>>traffic>>>uplink", 5), ("user>>>u2-l9>>>traffic>>>downlink", 5),
                         ("user>>>u3>>>traffic>>>uplink", 0), ("inbound>>>ss-5>>>traffic>>>uplink", 7)]):
            agent.collect_traffic()
        self.assertEqual(agent.active_users(), {"1": 0, "2": 0}, "没流量的、不属于用户的不算在线")
        agent.ACTIVE["1"] -= 90
        self.assertEqual(agent.active_users()["1"], 90)
        agent.ACTIVE["1"] -= 600
        self.assertEqual(agent.active_users(), {"2": 0}, "太久没用的不再上报")

    def ips(self, users, rc=0):
        out = json.dumps({"users": users}) if users is not None else ""
        with mock.patch.object(agent, "sh", return_value=subprocess.CompletedProcess([], rc, out, "")):
            return agent.online_ips()

    def test_online_ips(self):
        ip = lambda *a: [{"ip": x, "lastSeen": 1} for x in a]
        self.assertEqual(self.ips([{"email": "u1", "ips": ip("1.1.1.1", "2.2.2.2")}, {"email": "u1-l9", "ips": ip("2.2.2.2", "3.3.3.3")},
                                   {"email": "u2", "ips": ip("1.1.1.1", "[2001:db8::1]")}, {"email": "x", "ips": ip("9.9.9.9")}]),
                         {"1": 3, "2": 1}, "派生用户算本人、去重；IPv4 和 IPv6 分开数取大的")
        self.assertEqual(self.ips([]), {})
        self.assertEqual(self.ips(None, 2), {}, "内核不支持时不报")

    def test_cdn_real_ip(self):
        c, _ = build()
        for i in c["inbounds"]:
            self.assertEqual("sockopt" in i.get("streamSettings", {}), i["tag"].startswith("cf"), "只有 CDN 线路采信 X-Forwarded-For")
        self.assertTrue(c["policy"]["levels"]["0"]["statsUserOnline"])

    def test_report_clears_only_on_success(self):
        agent.PENDING.update({"1": {"up": 1, "down": 2}})
        with mock.patch.object(agent, "http", return_value=(500, b"")) as h:
            agent.report_traffic("https://p", "t")
        self.assertEqual(agent.PENDING, {"1": {"up": 1, "down": 2}}, "上报失败要留着下次再报")
        with mock.patch.object(agent, "http", return_value=(200, b"{}")) as h:
            agent.report_traffic("https://p", "t")
            self.assertEqual(h.call_args[0][2], {"items": [{"uid": 1, "up": 1, "down": 2}]})
        self.assertEqual(agent.PENDING, {})
        self.assertEqual(self.read(), {})

    def test_nothing_to_report(self):
        with mock.patch.object(agent, "http") as h:
            agent.report_traffic("https://p", "t")
        h.assert_not_called()


class RankTest(unittest.TestCase):
    def test_rank_cf(self):
        score = {
            "1.1.1.1": {"ms": 150, "r": [0.9, 1.0], "l": [0, 0]},
            "2.2.2.2": {"ms": 140, "r": [0.8, 0.8], "l": [0, 0]},
            "3.3.3.3": {"ms": 100, "r": [0.5], "l": [0.5, 0.5]},   # 丢包太多
            "4.4.4.4": {"ms": 0, "r": [0.1], "l": [0]},           # 没测通
        }
        self.assertEqual(agent.rank_cf(score), ["2.2.2.2", "1.1.1.1"])

    def test_single_sample_ranked_after(self):
        score = {"5.5.5.5": {"ms": 60, "r": [0.4], "l": [0]}, "1.1.1.1": {"ms": 150, "r": [0.9, 1.0], "l": [0, 0]}}
        self.assertEqual(agent.rank_cf(score), ["1.1.1.1", "5.5.5.5"], "只测过一次的不能排到前面")

    def test_ms_is_median_of_recent_batches(self):
        """同一个 IP 每批测出 109/121/220/78 ms，显示的应是中位数而不是最后一次"""
        state = {"cf_host": "x.example.com", "pool": ["9.9.9.9"], "cfscore": {}}
        agent.GP_TOKEN, agent.GP_USE = "", ""
        for avg in (109, 121, 220, 78):
            def fake(method, url, data=None, headers=None, timeout=30, avg=avg):
                if url == agent.GP_LIMITS:
                    return 200, json.dumps({"rateLimit": {"measurements": {"create": {"remaining": 249}}}}).encode()
                if method == "POST" and url == agent.GP:
                    return 202, json.dumps({"id": "m-" + data["target"]}).encode()
                if method == "GET":
                    return 200, json.dumps({"status": "finished", "results": [{"probe": {"asn": 4134, "city": "x"},
                        "result": {"status": "finished", "stats": {"avg": avg, "loss": 0}}}]}).encode()
                return 200, b"{}"
            with mock.patch.object(agent, "http", side_effect=fake), mock.patch.object(agent, "save"), mock.patch.object(agent.time, "sleep"), \
                 mock.patch.object(agent, "OPT_NEW", 0), mock.patch.object(agent.random, "shuffle"):
                state["cfscore"].setdefault("9.9.9.9", {"r": [], "l": [], "at": 0})
                state["cfscore"]["9.9.9.9"]["at"] = agent.time.time()
                agent.do_optimize("https://p", "t", state)
        self.assertEqual(state["cfscore"]["9.9.9.9"]["m"], [109, 121, 220, 78])
        self.assertEqual(state["cfscore"]["9.9.9.9"]["ms"], 121)


class IspTest(unittest.TestCase):
    def test_isp_stats(self):
        d = {"results": [
            {"probe": {"asn": 4134}, "result": {"status": "finished", "stats": {"loss": 0}}},
            {"probe": {"asn": 4134}, "result": {"status": "finished", "stats": {"loss": 100}}},
            {"probe": {"asn": 4837}, "result": {"status": "finished", "stats": {"loss": 33}}},
            {"probe": {"asn": 9808}, "result": {"status": "failed"}},
            {"probe": {"asn": 56040}, "result": {"status": "finished", "stats": {"loss": 0}}},
        ]}
        self.assertEqual(agent.isp_stats(d), {"电信": [1, 2], "联通": [1, 1], "移动": [1, 1]}, "按 ASN 归到三家运营商，未完成的不算")


    def test_https_stats(self):
        # 107 实测的样子：电信握手正常，联通握手 5 秒，移动连上端口但握手超时
        d = {"results": [
            {"probe": {"asn": 4134}, "result": {"status": "finished", "timings": {"tcp": 163, "tls": 398}}},
            {"probe": {"asn": 4134}, "result": {"status": "finished", "timings": {"tcp": 153, "tls": 175}}},
            {"probe": {"asn": 4837}, "result": {"status": "finished", "timings": {"tcp": 180, "tls": 5194}}},
            {"probe": {"asn": 9808}, "result": {"status": "failed", "timings": {"tcp": 187, "tls": None}}},
            {"probe": {"asn": 9808}, "result": {"status": "failed", "timings": {"tcp": None, "tls": None}}},
            {"probe": {"asn": 9808}, "result": {"status": "offline"}},
        ]}
        ok, tcp, tot, isp = agent.https_stats(d)
        self.assertEqual((ok, tcp, tot), (2, 4, 5), "握手 3 秒内才算成功；失败的也计入总数；探针离线不算")
        self.assertEqual(isp, {"电信": [2, 2], "联通": [0, 1], "移动": [0, 2]})


class XrayUpgradeTest(unittest.TestCase):
    def setUp(self):
        self.d = tempfile.mkdtemp()
        for f in agent.XRAY_FILES:
            with open(f"{self.d}/{f}", "w") as fh:
                fh.write("old")
        self.p = mock.patch.multiple(agent, XRAY_DIR=self.d, XRAY=f"{self.d}/np-xray")
        self.p.start()

    def tearDown(self):
        self.p.stop()
        import shutil
        shutil.rmtree(self.d, ignore_errors=True)

    def files(self):
        return {f: open(f"{self.d}/{f}").read() for f in agent.XRAY_FILES}

    def run_upgrade(self, test_rc=0, running=True, kernel_ok=True):
        def fake_dl(tag, dest):
            self.assertEqual(tag, "v" + agent.XRAY_GOOD, "不指定版本就用推荐版本")
            os.makedirs(dest, exist_ok=True)
            for f in agent.XRAY_FILES:
                with open(f"{dest}/{f}", "w") as fh:
                    fh.write("new")
        sh = lambda *c, **k: subprocess.CompletedProcess(c, test_rc if "-test" in c else 0, "", "bad config" if test_rc else "")
        with mock.patch.object(agent, "xray_version", return_value="25.1.1"), mock.patch.object(agent, "kernel_test", return_value=kernel_ok), \
             mock.patch.object(agent, "download_xray", side_effect=fake_dl), mock.patch.object(agent, "sh", side_effect=sh), \
             mock.patch.object(agent, "xray_running", return_value=running), mock.patch.object(agent.time, "sleep"):
            agent.upgrade_xray()

    def test_switch_to_given_version_skips_latest_lookup(self):
        def fake_dl(tag, dest):
            self.assertEqual(tag, "v25.3.6", "切换到用户选的版本（这里是降级）")
            os.makedirs(dest, exist_ok=True)
            for f in agent.XRAY_FILES:
                with open(f"{dest}/{f}", "w") as fh:
                    fh.write("old-ver")
        with mock.patch.object(agent, "xray_version", return_value="26.1.1"), mock.patch.object(agent, "kernel_test", return_value=True), \
             mock.patch.object(agent, "download_xray", side_effect=fake_dl), mock.patch.object(agent, "sh", return_value=subprocess.CompletedProcess([], 0, "", "")), \
             mock.patch.object(agent, "xray_running", return_value=True), mock.patch.object(agent.time, "sleep"):
            agent.upgrade_xray("25.3.6")
        self.assertEqual(set(self.files().values()), {"old-ver"})

    def test_failed_connection_test_keeps_old(self):
        with self.assertRaisesRegex(RuntimeError, "连接测试"):
            self.run_upgrade(kernel_ok=False)
        self.assertEqual(set(self.files().values()), {"old"})

    def test_kernel_test_blames_new_kernel_only(self):
        conf = {"inbounds": [{"streamSettings": {}}, {"streamSettings": {"realitySettings": {"dest": "a.com:443"}}}]}
        for new, old, want in ((True, True, True), (False, True, False), (False, False, True)):
            with mock.patch.object(agent, "load", return_value=conf), \
                 mock.patch.object(agent, "real_test", side_effect=lambda h, sni=None, xray=None: new if xray else old):
                self.assertEqual(agent.kernel_test("/x"), want)
        with mock.patch.object(agent, "load", return_value={}):
            self.assertTrue(agent.kernel_test("/x"), "没有直连线路就不用测")

    def test_first_install_uses_recommended(self):
        os.remove(f"{self.d}/np-xray")
        with mock.patch.object(agent, "download_xray") as dl:
            agent.ensure_xray()
        dl.assert_called_once_with("v" + agent.XRAY_GOOD, self.d)

    def test_same_version_noop(self):
        with mock.patch.object(agent, "xray_version", return_value="26.1.1"), mock.patch.object(agent, "download_xray") as dl:
            agent.upgrade_xray("v26.1.1")
        dl.assert_not_called()

    def test_upgrade_ok(self):
        self.run_upgrade()
        self.assertEqual(set(self.files().values()), {"new"})

    def test_incompatible_config_keeps_old(self):
        with self.assertRaisesRegex(RuntimeError, "不兼容"):
            self.run_upgrade(test_rc=1)
        self.assertEqual(set(self.files().values()), {"old"}, "新内核校验不过，旧内核不能动")

    def test_start_failure_rolls_back(self):
        with self.assertRaisesRegex(RuntimeError, "换回"):
            self.run_upgrade(running=False)
        self.assertEqual(set(self.files().values()), {"old"}, "新内核起不来要换回旧的")


class XrayControlTest(unittest.TestCase):
    def run_ctl(self, acts, state, running=True):
        calls = []
        with mock.patch.object(agent, "sh", side_effect=lambda *c, **k: calls.append(c) or subprocess.CompletedProcess(c, 0, "", "")), \
             mock.patch.object(agent, "xray_running", return_value=running), mock.patch.object(agent, "save"), \
             mock.patch.object(agent, "collect_traffic"), mock.patch.object(agent.time, "sleep"):
            err = agent.xray_control(acts, state, "旧错误")
        return calls, err

    def test_stop_sets_flag(self):
        state = {}
        calls, _ = self.run_ctl(["stop_xray"], state)
        self.assertTrue(state["xray_stopped"], "手动停止后 agent 不能自己再拉起来")
        self.assertIn(("systemctl", "stop", agent.XRAY_UNIT), calls)

    def test_start_clears_flag(self):
        state = {"xray_stopped": True}
        calls, _ = self.run_ctl(["start_xray"], state)
        self.assertNotIn("xray_stopped", state)
        self.assertIn(("systemctl", "restart", agent.XRAY_UNIT), calls)

    def test_switch_clears_flag_and_error(self):
        state = {"xray_stopped": True}
        with mock.patch.object(agent, "upgrade_xray") as up:
            _, err = self.run_ctl(["xray:26.10.31"], state)
        up.assert_called_once_with("26.10.31")
        self.assertIsNone(err)
        self.assertNotIn("xray_stopped", state)

    def test_no_action_keeps_error(self):
        _, err = self.run_ctl(["check"], {})
        self.assertEqual(err, "旧错误")


class DiagTest(unittest.TestCase):
    def test_mask_conf(self):
        c = {"inbounds": [{"settings": {"clients": [{"id": "11111111-2222-3333", "email": "u1"}], "password": "AAAAAAAAAAAAAAAA"},
                           "streamSettings": {"realitySettings": {"privateKey": "PRIVATEKEYVALUE123", "shortIds": ["ab"]}}}]}
        m = agent.mask_conf(c)
        self.assertEqual(m["inbounds"][0]["settings"]["clients"][0]["id"], "11111111…")
        self.assertEqual(m["inbounds"][0]["settings"]["password"], "AAAAAAAA…")
        self.assertEqual(m["inbounds"][0]["streamSettings"]["realitySettings"]["privateKey"], "PRIVATEK…")
        self.assertEqual(m["inbounds"][0]["settings"]["clients"][0]["email"], "u1", "不是密钥的字段不动")
        self.assertNotIn("PRIVATEKEYVALUE123", json.dumps(m))


class MetricsTest(unittest.TestCase):
    FILES = {
        "/proc/meminfo": "MemTotal:  2000 kB\nMemAvailable: 500 kB\nSwapTotal: 1000 kB\nSwapFree: 900 kB\n",
        "/proc/net/sockstat": "sockets: used 1\nTCP: inuse 18 orphan 1\nUDP: inuse 1 mem 0\n",
        "/proc/net/sockstat6": "TCP6: inuse 6\nUDP6: inuse 2\n",
        "/proc/net/route": "Iface Destination Gateway\ndocker0 0000FEA9 00000000\neth0 00000000 0101A8C0\n",
        "/proc/net/dev": "Inter-|\n face |\n  eth0: 1000 1 0 0 0 0 0 0 2000 1 0 0 0 0 0 0\ndocker0: 99999 1 0 0 0 0 0 0 99999 1 0 0 0 0 0 0\n",
        "/proc/stat": "cpu  100 0 100 700 100 0 0 0 0 0\n",
    }

    def test_readers(self):
        with mock.patch.object(agent, "_read", side_effect=lambda p: self.FILES[p]), \
             mock.patch.object(agent.shutil, "disk_usage", return_value=mock.Mock(total=100, used=40)):
            g = agent.read_gauges()
            c = agent.read_counters()
            iface = agent.default_iface()
        self.assertEqual((g["mem_total"], g["mem_used"]), (2000 * 1024, 1500 * 1024))
        self.assertEqual((g["swap_used"], g["tcp"], g["udp"]), (100 * 1024, 24, 3), "TCP/UDP 含 IPv6")
        self.assertEqual(iface, "eth0", "默认路由所在网卡")
        self.assertEqual(c, (800, 1000, 1000, 2000), "只算默认路由网卡，不算 docker0")


class UpgradeTest(unittest.TestCase):
    def test_upgrade_runs_outside_agent(self):
        with mock.patch.object(agent, "sh", return_value=subprocess.CompletedProcess([], 0, "", "")) as s:
            agent.upgrade("https://np.example.com")
        cmd = s.call_args[0]
        self.assertEqual(cmd[0], "systemd-run", "要脱离 agent 自己的进程组，否则重启 agent 时会把升级脚本一起杀掉")
        self.assertIn("--update https://np.example.com", cmd[-1])
        with mock.patch.object(agent, "sh", return_value=subprocess.CompletedProcess([], 0, "", "")) as s:
            agent.upgrade("https://x.example.com;rm -rf /")
        self.assertIn("'https://x.example.com;rm -rf /'", s.call_args[0][-1], "面板地址要加引号，不能被当成命令执行")


class GlobalpingTest(unittest.TestCase):
    def setUp(self):
        agent.GP_TOKEN, agent.GP_USE = "", ""
        agent.GP_STAT.update(auth=False, bad=False, low_at=0, left=None)

    def limits(self, anon, tok=None):
        """模拟 /v1/limits：anon/tok 是剩余额度，tok="bad" 表示令牌无效"""
        def fake(method, url, data=None, headers=None, timeout=30):
            self.assertEqual(url, agent.GP_LIMITS, "额度不够时不能发起测量")
            if (headers or {}).get("authorization"):
                if tok == "bad":
                    return 401, b"{}"
                return 200, json.dumps({"rateLimit": {"measurements": {"create": {"remaining": tok}}}, "credits": {"remaining": 5}}).encode()
            return 200, json.dumps({"rateLimit": {"measurements": {"create": {"remaining": anon}}}}).encode()
        return mock.patch.object(agent, "http", side_effect=fake)

    def test_anonymous(self):
        with self.limits(250):
            self.assertTrue(agent.gp_pick(agent.CHECK_COST))
        self.assertEqual(agent.GP_USE, "")

    def test_token_first_then_fallback(self):
        agent.GP_TOKEN = "T"
        with self.limits(250, 400):
            self.assertTrue(agent.gp_pick(100))
        self.assertEqual((agent.GP_USE, agent.GP_STAT["auth"], agent.GP_STAT["left"]), ("T", True, 405), "token 额度 + credits")
        with self.limits(250, 10):
            self.assertTrue(agent.gp_pick(100))
        self.assertEqual((agent.GP_USE, agent.GP_STAT["auth"]), ("", False), "token 额度用完时用 VPS 自己的匿名额度")

    def test_bad_token(self):
        agent.GP_TOKEN = "T"
        with self.limits(250, "bad"):
            self.assertTrue(agent.gp_pick(10))
        self.assertTrue(agent.GP_STAT["bad"])
        self.assertEqual(agent.GP_USE, "")

    def test_low_skips_without_spending(self):
        state = {"routes": [{"kind": "reality", "port": 443}]}
        with self.limits(20):
            self.assertFalse(agent.do_check("https://p", "t", state, "1.2.3.4"), "返回 False，主循环 15 分钟后重试")
        self.assertGreater(agent.GP_STAT["low_at"], 0, "上报给面板显示额度不足")
        with self.limits(20):
            self.assertFalse(agent.do_optimize("https://p", "t", {"cf_host": "x.example.com"}))


class CdnTest(unittest.TestCase):
    RT = [{"kind": "cf", "port": 2053, "params": {"path": "/a"}}, {"kind": "cfws", "port": 2083, "params": {"path": "/b"}}]

    def line(self, reply, kind="cf"):
        t = mock.MagicMock()
        t.recv.side_effect = [reply, b""]
        ctx = mock.MagicMock()
        ctx.wrap_socket.return_value.__enter__.return_value = t
        with mock.patch.object(agent.socket, "create_connection"), mock.patch.object(agent.ssl, "create_default_context", return_value=ctx):
            return agent.test_cdn_line("104.16.0.1", "n1.example.com", kind, 2053, "/a")

    def test_line(self):
        self.assertTrue(self.line(b"HTTP/1.1 200 OK\r\nX-Padding: XXX\r\n\r\n")["ok"])
        self.assertTrue(self.line(b"HTTP/1.1 101 Switching Protocols\r\n\r\n", "cfws")["ok"])
        self.assertFalse(self.line(b"HTTP/1.1 200 OK\r\n\r\nhi")["ok"], "别的网站返回 200 不算通")
        self.assertFalse(self.line(b"HTTP/1.1 200 OK\r\n\r\n", "cfws")["ok"])
        for code, why in ((521, "放行端口 2053"), (522, "A 记录"), (400, "完全"), (526, "完全"), (403, "安全规则"), (404, "没有到达本节点")):
            self.assertIn(why, self.line(f"HTTP/1.1 {code} x\r\n\r\n".encode())["err"])
        self.assertIn("没有响应", self.line(b"")["err"])

    def test_dns(self):
        addr = lambda ip: mock.patch.object(agent.socket, "getaddrinfo", return_value=[(2, 1, 6, "", (ip, 0))])
        with mock.patch.object(agent.socket, "getaddrinfo", side_effect=agent.socket.gaierror):
            self.assertEqual(agent.test_cdn("n1.example.com", self.RT)["dns"], "none")
        with addr("203.0.113.10"):
            self.assertEqual(agent.test_cdn("n1.example.com", self.RT)["dns"], "direct")
        bad, good = {"ok": False, "ms": 0, "err": "x"}, {"ok": True, "ms": 9, "err": ""}
        with addr("172.67.1.1"), mock.patch.object(agent.time, "sleep"), \
             mock.patch.object(agent, "test_cdn_line", side_effect=[bad, good]) as m:
            r = agent.test_cdn("n1.example.com", self.RT[:1])
        self.assertEqual((r["dns"], r["lines"]["cf"]["ok"], m.call_count), ("proxied", True, 2), "失败先复测一次")

    def test_skip_when_xray_down(self):
        st = {"cf_host": "n1.example.com", "routes": self.RT, "cdn": {"at": 1}}
        with mock.patch.object(agent, "xray_running", return_value=False), mock.patch.object(agent, "test_cdn") as m:
            agent.check_cdn(st)
        m.assert_not_called()
        self.assertEqual(st["cdn"], {"at": 1})


if __name__ == "__main__":
    unittest.main()
