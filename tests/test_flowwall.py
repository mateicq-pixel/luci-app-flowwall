"""Comprehensive Unit, Integration & 10,000-Rule Stress Tests for FlowWall."""

from __future__ import annotations

import os
import shutil
import socket
import struct
import sys
import tempfile
import time
import unittest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, ROOT)

from flowwall.behavior import BehavioralEngine  # noqa: E402
from flowwall.daemon import FlowWallDaemon  # noqa: E402
from flowwall.enforcer import PolicyEnforcer  # noqa: E402
from flowwall.l7_inspector import inspect_l7_payload, parse_tls_client_hello  # noqa: E402
from flowwall.learner import AutoLearner  # noqa: E402
from flowwall.matcher import AhoCorasickAutomaton, RadixCIDRMatcher, parse_hex_or_ascii  # noqa: E402
from flowwall.sigdb import SignatureDatabase  # noqa: E402


def build_synthetic_tls_client_hello(sni: str = "gemini.google.com", alpn: str = "h2") -> bytes:
    """Construct a valid RFC-compliant TLS 1.2/1.3 ClientHello record for testing."""
    sni_b = sni.encode("ascii")
    sni_ext_body = struct.pack("!HBH", len(sni_b) + 3, 0, len(sni_b)) + sni_b
    sni_ext = struct.pack("!HH", 0x0000, len(sni_ext_body)) + sni_ext_body

    alpn_b = alpn.encode("ascii")
    alpn_list = struct.pack("!B", len(alpn_b)) + alpn_b
    alpn_body = struct.pack("!H", len(alpn_list)) + alpn_list
    alpn_ext = struct.pack("!HH", 0x0010, len(alpn_body)) + alpn_body

    sup_ver_body = struct.pack("!BH", 2, 0x0304)  # TLS 1.3
    sup_ver_ext = struct.pack("!HH", 0x002B, len(sup_ver_body)) + sup_ver_body

    groups_body = struct.pack("!HHH", 4, 0x001D, 0x0017)
    groups_ext = struct.pack("!HH", 0x000A, len(groups_body)) + groups_body

    exts = sni_ext + alpn_ext + sup_ver_ext + groups_ext
    ciphers = struct.pack("!HHH", 0x1301, 0x1302, 0xC02B)
    ch_body = (
        struct.pack("!H", 0x0303)
        + (b"\x11" * 32)
        + b"\x00"
        + struct.pack("!H", len(ciphers)) + ciphers
        + b"\x01\x00"
        + struct.pack("!H", len(exts)) + exts
    )
    hs = b"\x01" + struct.pack("!I", len(ch_body))[1:] + ch_body
    return b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs


def build_minimal_pcap(frames: list[tuple[str, int, str, int, bytes]]) -> bytes:
    """Create a valid Ethernet+IPv4+TCP standard PCAP byte buffer."""
    out = bytearray(struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
    for idx, (sip, sport, dip, dport, payload) in enumerate(frames):
        tcp = struct.pack("!HHIIBBHHH", sport, dport, 1, 1, 0x50, 0x18, 8192, 0, 0) + payload
        ip_tot = 20 + len(tcp)
        ip_hdr = (
            struct.pack("!BBHHHBBH", 0x45, 0, ip_tot, idx + 1, 0, 64, 6, 0)
            + socket.inet_aton(sip)
            + socket.inet_aton(dip)
        )
        eth = (b"\xaa" * 6) + (b"\xbb" * 6) + b"\x08\x00" + ip_hdr + tcp
        out.extend(struct.pack("<IIII", 1700000000 + idx, 0, len(eth), len(eth)))
        out.extend(eth)
    return bytes(out)


class FlowWallTestSuite(unittest.TestCase):
    def setUp(self) -> None:
        self.tmpdir = tempfile.mkdtemp(prefix="flowwall_ut_")
        self.sigdir = os.path.join(self.tmpdir, "signatures")
        os.makedirs(self.sigdir, exist_ok=True)
        builtin_src = os.path.join(ROOT, "luci-app-flowwall", "root", "etc", "flowwall", "signatures", "builtin.json")
        shutil.copy2(builtin_src, os.path.join(self.sigdir, "builtin.json"))

    def tearDown(self) -> None:
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def test_01_four_unlimited_guarantees_and_10000_signatures(self) -> None:
        """Verify >64 categories, >200B single pattern, and 10,000 rules on 1 app."""
        sdb = SignatureDatabase(self.tmpdir)

        # 1) Create 50 new categories dynamically (exceeding OAF's 16-category limit)
        for c in range(50):
            sdb.upsert_custom_app(
                app_id=f"dyn_app_{c}",
                name=f"动态应用_{c}",
                category_id=f"cat_{c}",
                category_name=f"动态分类_{c}",
                signatures=[{"type": "payload_ascii", "value": f"DYN_PROTO_TAG_{c:03d}_PAYLOAD"}],
            )

        # 2) Single app with 10,000 signatures including a 240-byte ultra-long signature (>31B OAF cap)
        long_sig = "FLOWWALL_ULTRA_LONG_SIGNATURE_" + ("X" * 190) + "_END_MARKER_9999"
        self.assertGreater(len(long_sig), 220)

        ten_k_sigs = [
            {"type": "payload_ascii", "value": f"BULK_FEATURE_SIG_{i:05d}_MAGIC"}
            for i in range(9999)
        ]
        ten_k_sigs.append({"type": "payload_ascii", "value": long_sig})

        t0 = time.perf_counter()
        sdb.upsert_custom_app(
            app_id="mega_app",
            name="万级特征测试应用",
            category_id="stress_cat",
            category_name="压测分组",
            signatures=ten_k_sigs,
            replace_signatures=True,
        )
        compile_ms = (time.perf_counter() - t0) * 1000.0

        summary = sdb.summary()
        self.assertGreaterEqual(summary["category_count"], 60)
        self.assertGreaterEqual(summary["ac_max_pattern_len"], 220)
        self.assertGreaterEqual(sdb.engine.apps["mega_app"]["sig_count"], 10000)

        # Verify O(L) packet match hits the 10,000th (240-byte) signature accurately
        pkt = b"\x00\x01\x02" + long_sig.encode("utf-8") + b"\xfe\xff"
        t1 = time.perf_counter()
        app, cat, layer = sdb.identify(proto="tcp", dport=49152, payload=pkt, strict_no_domain=True)
        scan_us = (time.perf_counter() - t1) * 1e6
        self.assertEqual(app, "万级特征测试应用")
        self.assertEqual(cat, "压测分组")
        self.assertEqual(layer, "payload_ac")
        print(f"[PASS] 10,000-sig compile={compile_ms:.1f}ms, single-packet scan={scan_us:.1f}us, cats={summary['category_count']}")

    def test_02_l7_inspector_tls_ja3_ja4_bt_stun_wireguard(self) -> None:
        """Verify port-independent L7 packet inspection without DNS."""
        ch = build_synthetic_tls_client_hello("chat.openai.com", "h2")
        meta = parse_tls_client_hello(ch)
        self.assertIsNotNone(meta)
        assert meta is not None
        self.assertEqual(len(meta.ja3_hash), 32)
        self.assertTrue(meta.ja4_fp.startswith("t13d"))
        self.assertEqual(meta.alpn, "h2")

        # BitTorrent peer handshake on random port 9984
        bt_pkt = parse_hex_or_ascii("payload_mixed", "|13|BitTorrent protocol|00 00 00 00 00 10 00 05|")
        self.assertEqual(inspect_l7_payload("tcp", bt_pkt).l7_proto, "BitTorrent")

        # BitTorrent DHT over UDP
        dht_pkt = b"d1:ad2:id20:abcdefghij0123456789e1:q4:ping1:t2:aa1:y1:qe"
        self.assertEqual(inspect_l7_payload("udp", dht_pkt).l7_proto, "BitTorrent.DHT")

        # STUN / WebRTC Magic Cookie
        stun_pkt = b"\x00\x01\x00\x00\x21\x12\xa4\x42" + (b"\x01" * 12)
        self.assertEqual(inspect_l7_payload("udp", stun_pkt).l7_proto, "STUN")

        # WireGuard Initiation (148 bytes, type=1)
        wg_pkt = b"\x01\x00\x00\x00" + (b"\x77" * 144)
        self.assertEqual(inspect_l7_payload("udp", wg_pkt).l7_proto, "WireGuard")

    def test_03_strict_zero_domain_and_no_https_fallback(self) -> None:
        """Verify strict_no_domain=True identifies via CIDR/payload/behavior and rejects HTTPS names."""
        sdb = SignatureDatabase(self.tmpdir)

        # Reject lazy generic 'HTTPS' app registration
        with self.assertRaises(ValueError):
            sdb.upsert_custom_app(
                app_id="bad",
                name="HTTPS加密流量",
                category_id="cloud",
                signatures=[{"type": "port", "value": "tcp/443"}],
            )

        # Pure IPv4 & IPv6 CIDR identification with strict_no_domain=True
        app, _, layer = sdb.identify(proto="tcp", dport=443, dst_ip="149.154.167.99", host_hint="telegram.org", strict_no_domain=True)
        self.assertEqual((app, layer), ("Telegram", "ip_cidr"))

        app6, _, layer6 = sdb.identify(proto="udp", dport=443, dst_ip="2606:4700::6810:85e5", strict_no_domain=True)
        self.assertEqual((app6, layer6), ("Cloudflare", "ip_cidr"))

    def test_04_sangfor_sliding_window_action_and_m365_no_false_video(self) -> None:
        """Verify sliding-window behavioral actions & ensure 299KB M365 burst is NOT '视频/直播'."""
        beh = BehavioralEngine()
        cfg = {"video_rate_kb": 120, "upload_rate_kb": 50, "download_rate_kb": 400, "chat_rate_kb": 8, "call_min_rate_kb": 2}

        # Case A: Microsoft 365 short 299KB web burst -> must be '网页/API', NEVER '视频/直播'!
        k_m365 = ("10.172.100.252", "20.190.150.10", 51234, 443, "tcp")
        _, f_m365 = beh.update_flow(k_m365, 1003.0, 2.0, 46000, 299500, 80, 240)
        act_m365 = beh.classify_action(
            app="Microsoft / M365", category="办公与协作", proto="tcp", dport=443, l7_proto="TLS", features=f_m365, cfg=cfg
        )
        self.assertEqual(act_m365, "网页/API")

        # Case B: Sustained symmetric small-packet UDP -> '语音/视频通话'
        k_call = ("10.172.100.129", "203.0.113.88", 55000, 34780, "udp")
        f_call = {}
        for step in range(4):
            _, f_call = beh.update_flow(k_call, 2000.0 + step * 3.0, 3.0, 24000, 26000, 150, 155)
        act_call = beh.classify_action(
            app="微信", category="即时通讯", proto="udp", dport=34780, l7_proto="", features=f_call, cfg=cfg
        )
        self.assertEqual(act_call, "语音/视频通话")

        # Case C: Gemini 1.5MB prompt upload -> 'AI对话/请求' (not misclassified as file upload)
        k_ai = ("10.172.100.252", "142.250.199.10", 52000, 443, "tcp")
        _, f_ai = beh.update_flow(k_ai, 3003.0, 3.0, 1500000, 4000, 1100, 15)
        act_ai = beh.classify_action(
            app="Gemini", category="AI与大模型", proto="tcp", dport=443, l7_proto="TLS", features=f_ai, cfg=cfg
        )
        self.assertEqual(act_ai, "AI对话/请求")

    def test_05_daemon_peer_correlation_pcap_learning_and_firewall_safety(self) -> None:
        """End-to-end daemon conntrack pipeline + encrypted BT correlation + anti-lockout + PCAP learn."""
        d_data = os.path.join(self.tmpdir, "data")
        d_run = os.path.join(self.tmpdir, "run")
        daemon = FlowWallDaemon(config_dir=self.tmpdir, data_dir=d_data, runtime_dir=d_run, dry_run=True)

        # Simulate encrypted BT TCP stream on random port 9984 correlated via active UDP/6881 DHT host
        ct_t0 = [
            "ipv4 2 udp 17 30 src=10.172.100.252 dst=41.90.141.117 sport=6881 dport=7313 packets=1 bytes=120 src=41.90.141.117 dst=220.192.93.14 sport=7313 dport=6881 packets=1 bytes=110\n",
            "ipv4 2 tcp 6 300 ESTABLISHED src=10.172.100.252 dst=123.156.68.16 sport=2801 dport=9984 packets=10 bytes=1400 src=123.156.68.16 dst=220.192.93.14 sport=9984 dport=2801 packets=10 bytes=600\n",
        ]
        ct_t1 = [
            "ipv4 2 udp 17 30 src=10.172.100.252 dst=41.90.141.117 sport=6881 dport=7313 packets=10 bytes=1400 src=41.90.141.117 dst=220.192.93.14 sport=7313 dport=6881 packets=8 bytes=980\n",
            "ipv4 2 tcp 6 300 ESTABLISHED src=10.172.100.252 dst=123.156.68.16 sport=2801 dport=9984 packets=600 bytes=820000 src=123.156.68.16 dst=220.192.93.14 sport=9984 dport=2801 packets=90 bytes=5400\n",
        ]
        daemon.parse_conntrack_lines(ct_t0, 1000.0, 3.0, first=True)
        daemon.parse_conntrack_lines(ct_t1, 1003.0, 3.0, first=False)
        snap = daemon.publish(1003.0)
        daemon.db.close()

        self.assertEqual(snap["recognition"]["non_domain_pct"], 100.0)
        self.assertEqual(snap["recognition"]["total_pct"], 100.0)
        bt_acts = snap["actions"]["by_app"].get("BitTorrent / Motrix", {})
        self.assertIn("上传/做种", bt_acts)

        # Anti-lockout firewall test: must refuse banning LAN / router IP, allow banning external IP
        enf = PolicyEnforcer(self.tmpdir, dry_run=True)
        ok_lan, _ = enf.ban_ip("10.172.100.252", "误操作测试")
        self.assertFalse(ok_lan)
        ok_ext, _ = enf.ban_ip("194.180.48.162", "RDP暴破")
        self.assertTrue(ok_ext)
        nft_txt = enf.render_nft_script()
        self.assertIn("table inet flowwall", nft_txt)
        self.assertIn("194.180.48.162", nft_txt)
        self.assertNotIn("10.172.100.252", nft_txt)

        # Offline PCAP learning test
        pcap_p = os.path.join(self.tmpdir, "sample.pcap")
        ch = build_synthetic_tls_client_hello("api.custom-game.net", "h2")
        with open(pcap_p, "wb") as f:
            f.write(build_minimal_pcap([("10.172.100.252", 54321, "198.51.100.77", 8443, ch)]))
        learned = SignatureDatabase(self.tmpdir).learn_from_pcap(pcap_p, commit_app_id="custom_game", commit_name="自定义游戏")
        self.assertTrue(learned["committed"])
        self.assertEqual(learned["packets"], 1)
        self.assertEqual(len(learned["ja3"]), 1)

        # Continuous multi-track AutoLearner test (Non-domain L7 + dedicated /24 CIDR)
        sdb2 = SignatureDatabase(self.tmpdir)
        before_sigs = sdb2.engine.total_signatures
        al = AutoLearner(self.tmpdir, d_data, sdb2)
        res_learn = al.learn_now(
            live_ntop_flows=[
                {
                    "server": {"ip": "8.210.55.12", "name": "api.feishu.cn"},
                    "protocol": {"l4": "TCP", "l7": "TLS.FeishuMeeting"},
                }
            ],
            live_clash_conns=[],
        )
        self.assertTrue(res_learn["ok"])
        self.assertGreaterEqual(res_learn["added_non_domain"], 2)  # new l7_proto + new /32 CIDR
        self.assertGreater(sdb2.engine.total_signatures, before_sigs)
        self.assertTrue(len(al.get_logs()) >= 1)

        # Verify app_windows duration/traffic stats, terminal live apps & 1-click app block/unblock
        self.assertTrue(len(snap["app_windows"]["24h"]) >= 1)
        self.assertGreater(snap["app_windows"]["24h"][0]["dur_sec"], 0)
        self.assertTrue(len(snap["terminals"]) >= 1)

        ok_blk, _, blk_list = enf.toggle_block_app("抖音", "*", True)
        self.assertTrue(ok_blk)
        self.assertIn("抖音", blk_list)
        self.assertIsNotNone(enf.match_app_policy(src_ip="10.172.100.129", app="抖音", category="视频与短剧", action="视频/直播"))
        ok_unblk, _, blk_list2 = enf.toggle_block_app("抖音", "*", False)
        self.assertTrue(ok_unblk)
        self.assertNotIn("抖音", blk_list2)

        # Verify user curated .cfg byte_offset / host_keyword / icon sync
        fake_cfg = os.path.join(self.tmpdir, "my_curated.cfg")
        fake_icons_src = os.path.join(self.tmpdir, "icons_src")
        fake_icons_dst = os.path.join(self.tmpdir, "icons_dst")
        os.makedirs(fake_icons_src, exist_ok=True)
        with open(os.path.join(fake_icons_src, "18156.png"), "wb") as f:
            f.write(b"\x89PNG\r\n\x1a\n")
        with open(fake_cfg, "w", encoding="utf-8") as f:
            f.write("#class drama 18 短剧\n")
            f.write("18156~红果短剧:[tcp;;;;;00:ab|01:cd|-1:ef,tcp;;;qznovel;;,tcp;;80;;/hongguo/v1;]\n")
        sync_res = al.sync_user_oaf_assets(cfg_paths=(fake_cfg,), src_icon_dir=fake_icons_src, dst_icon_dir=fake_icons_dst)
        self.assertTrue(sync_res["ok"])
        self.assertEqual(sync_res["copied_icons"], 1)
        self.assertGreaterEqual(sync_res["byte_signatures"], 2)
        # Match positional byte-offset with negative trailing byte -1:ef!
        hit_app, hit_cat, hit_layer = sdb2.identify(proto="tcp", dport=9001, payload=b"\xab\xcd\x11\x22\xef", strict_no_domain=True)
        self.assertEqual((hit_app, hit_cat, hit_layer), ("红果短剧", "短剧", "payload_ac"))
        # Match single-word host_keyword 'qznovel' against full host
        kw_app, _, kw_layer = sdb2.identify(proto="tcp", dport=443, host_hint="v11.qznovelvod.com")
        self.assertEqual((kw_app, kw_layer), ("红果短剧", "domain_opt"))

    def test_06_anti_misidentification_and_action_accuracy(self) -> None:
        """Verify umbrella refinement, dedicated port priority, shared JA3 eviction, and non-video download action."""
        sdb = SignatureDatabase(self.tmpdir)

        # 1. Umbrella Google l7_proto refined to Gemini via specific SNI/host
        app_g, _, layer_g = sdb.identify(
            proto="tcp", dport=443, ndpi_l7="TLS.Google", host_hint="generativelanguage.googleapis.com"
        )
        self.assertEqual((app_g, layer_g), ("Gemini", "domain_opt"))

        # 2. Dedicated port tcp/7844 -> Cloudflare Tunnel beats broad Cloudflare CIDR 198.41.128.0/17
        app_cf, _, layer_cf = sdb.identify(proto="tcp", dport=7844, dst_ip="198.41.192.57", strict_no_domain=True)
        self.assertEqual((app_cf, layer_cf), ("Cloudflare Tunnel", "port"))

        # 3. Dedicated port tcp/5683 -> 华为智慧生活 (IoT) beats generic cloud rules
        app_iot, _, layer_iot = sdb.identify(proto="tcp", dport=5683, dst_ip="49.4.45.21", strict_no_domain=True)
        self.assertEqual((app_iot, layer_iot), ("华为智慧生活", "port"))

        # 4. Short host_keyword must not match inside unrelated words
        sdb.upsert_custom_app(
            app_id="test_zoom", name="Zoom测试", category_id="office",
            signatures=[{"type": "host_keyword", "value": "zoom"}],
        )
        hit_bad, _, _ = sdb.identify(proto="tcp", dport=443, host_hint="myzoomable.example.org")
        self.assertNotEqual(hit_bad, "Zoom测试")
        hit_ok, _, _ = sdb.identify(proto="tcp", dport=443, host_hint="us02web.zoom.example.org")
        self.assertEqual(hit_ok, "Zoom测试")

        # 5. Non-video large bulk download (Microsoft 365 / 华为应用市场 / 飞牛NAS) -> '下载', NEVER '视频/直播'
        beh = BehavioralEngine()
        cfg = {"video_rate_kb": 120, "upload_rate_kb": 50, "download_rate_kb": 400, "chat_rate_kb": 8, "call_min_rate_kb": 2}
        k_dl = ("10.172.100.252", "110.242.68.66", 55111, 443, "tcp")
        f_dl = {}
        for i in range(4):
            _, f_dl = beh.update_flow(k_dl, 5000.0 + i * 3.0, 3.0, 20000, 1200000, 30, 900)
        act_dl = beh.classify_action(
            app="华为应用市场", category="系统与网络", proto="tcp", dport=443, l7_proto="TLS", features=f_dl, cfg=cfg
        )
        self.assertEqual(act_dl, "下载")

        # 6. Music app sustained audio stream -> '音乐/音频', NOT '视频/直播'
        act_mus = beh.classify_action(
            app="汽水音乐", category="音乐", proto="tcp", dport=443, l7_proto="TLS", features=f_dl, cfg=cfg
        )
        self.assertEqual(act_mus, "音乐/音频")

        # 7. Shared multi-app /24 must be evicted from peer_cdn_cluster (no A->B hijack)
        beh.peers.observe("10.172.100.252", "203.0.113.10", 443, "抖音", "视频与短剧", "TLS", 6000.0)
        beh.peers.observe("10.172.100.252", "203.0.113.11", 443, "汽水音乐", "音乐", "TLS", 6001.0)
        inferred = beh.peers.infer_unidentified(("10.172.100.252", "203.0.113.12", 55000, 443, "tcp"), f_dl, cfg)
        self.assertIsNone(inferred)

        # 8. Multi-app JA3 conflict auto-eviction in FlowWallDaemon
        import json
        d_data = os.path.join(self.tmpdir, "data6")
        d_run = os.path.join(self.tmpdir, "run6")
        dm = FlowWallDaemon(config_dir=self.tmpdir, data_dir=d_data, runtime_dir=d_run, dry_run=True)
        # Seed a previously mislearned JA3 on 抖音
        with open(dm.sigdb.l7fp_learned_path, "w", encoding="utf-8") as f:
            json.dump({
                "categories": {"video": "视频与短剧"},
                "apps": [{"id": "douyin", "name": "抖音", "category": "video", "priority": 105,
                          "signatures": [{"type": "ja3", "value": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}]}],
                "shared_ja3s": [],
            }, f)
        dm.sigdb.reload(force=True)
        self.assertIn("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", dm.sigdb.engine.ja3_map)
        # Now votes show Chrome/shared JA3 used by both 抖音 and 豆包 -> must evict!
        dm._ja3_votes["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"]["抖音"] = 8
        dm._ja3_votes["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"]["豆包"] = 6
        dm._ja3_learn_ts = 0.0
        dm.maybe_learn_l7fp(1000.0)
        dm.db.close()
        self.assertNotIn("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", dm.sigdb.engine.ja3_map)

    def test_07_native_security_engine_all_in_one(self) -> None:
        """Verify built-in banIP + Gately native security engine & RFC1918 anti-lockout."""
        from flowwall.security_engine import NativeSecurityEngine, is_safe_internal_ip

        self.assertTrue(is_safe_internal_ip("10.172.100.252"))
        self.assertTrue(is_safe_internal_ip("192.168.1.1"))
        self.assertTrue(is_safe_internal_ip("127.0.0.1"))
        self.assertFalse(is_safe_internal_ip("194.180.48.162"))

        d_data = os.path.join(self.tmpdir, "sec_data")
        enf = PolicyEnforcer(self.tmpdir, dry_run=True, data_dir=d_data)
        sec = enf.sec_engine
        # Must refuse auto-banning LAN IP, allow external attacker IP
        self.assertFalse(sec.add_auto_ban("10.172.100.252", "误封测试", dry_run=True))
        self.assertTrue(sec.add_auto_ban("194.180.48.162", "蜜罐诱饵 TCP/3389", "TCP/3389", dry_run=True))

        nft = enf.render_nft_script()
        self.assertIn("set threat_v4", nft)
        self.assertIn("set autoban_v4", nft)
        self.assertIn("194.180.48.162", nft)
        self.assertIn("FW_HONEYPOT:", nft)
        self.assertIn("FW_SCAN:", nft)
        # RFC1918 accept rule must appear BEFORE any drop rule in chain input
        self.assertLess(nft.index("10.0.0.0/8"), nft.index("@blacklist_v4 counter drop"))

        summ = sec.status_summary()
        self.assertEqual(summ["autoban_count"], 1)
        self.assertGreaterEqual(len(summ["recent_events"]), 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
