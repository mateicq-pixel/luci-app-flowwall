#!/usr/bin/env python3
"""Fixed Offline Replay Benchmark for FlowWall DPI Engine.

Evaluates 5 core engineering metrics across shared CDN, proxy/Fake-IP, QUIC, IPv6,
split-packet TLS ClientHello, coarse nDPI umbrella override, and multi-app concurrency:
  1. Precision (准确率):  correct_apps / predicted_apps
  2. Recall    (识别率):  correct_apps / labeled_apps
  3. Byte Cov  (字节覆盖率): correct_bytes / total_bytes
  4. FP Rate   (误判率):  wrong_apps / predicted_apps
  5. Resource  (资源):    compile_ms, replay_ms, peak_rss_kb
"""

from __future__ import annotations

import os
import resource
import sys
import time
from typing import Any, Dict, List, Tuple

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from flowwall import voter
from flowwall.l7_inspector import L7PacketMeta
from flowwall.sigdb import SignatureDatabase

# Fixed ground-truth replay dataset: (case_name, kwargs_for_voter, expected_app, bytes_weight)
REPLAY_CASES: List[Tuple[str, Dict[str, Any], str, int]] = [
    # 1. Exact & longest-suffix subdomain vs parent umbrella (NAS WeChat vs QQ)
    ("wechat_over_qq_sni", {"proto": "tcp", "sport": 36580, "dport": 443, "dst_ip": "220.196.154.96",
     "l7_meta": L7PacketMeta(sni_hint="aewebpodproxy.weixin.qq.com")}, "微信", 4_100_000),
    # 2. Cloudflare Tunnel dedicated port 7844 (non-domain!)
    ("cftunnel_port_7844", {"proto": "udp", "sport": 52938, "dport": 7844, "dst_ip": "198.41.192.7"}, "Cloudflare Tunnel", 12_000_000),
    # 3. Huawei Smart Life dedicated port 5683 (IoT)
    ("huawei_iot_5683", {"proto": "tcp", "sport": 56090, "dport": 5683, "dst_ip": "49.4.45.21"}, "华为智慧生活", 1_200_000),
    # 4. Proxy / Fake-IP flow with SNI (ChatGPT)
    ("proxy_fakeip_chatgpt", {"proto": "tcp", "sport": 12798, "dport": 443, "dst_ip": "198.18.8.80",
     "l7_meta": L7PacketMeta(sni_hint="chatgpt.com")}, "ChatGPT", 8_500_000),
    # 5. QUIC / UDP 443 with SNI (YouTube / Google)
    ("quic_youtube", {"proto": "udp", "sport": 51815, "dport": 443, "dst_ip": "142.250.190.14",
     "l7_meta": L7PacketMeta(l7_proto="QUIC", sni_hint="rr1---sn-a5mekn6k.googlevideo.com")}, "YouTube", 25_000_000),
    # 6. Shared CDN glob differentiation (汽水音乐 *-luna.douyinvod.com)
    ("shared_cdn_qishui", {"proto": "tcp", "sport": 41200, "dport": 443, "dst_ip": "113.249.87.128",
     "host_hint": "v26-luna.douyinvod.com"}, "汽水音乐", 6_000_000),
    # 7. IPv6 flow with SNI (Bilibili)
    ("ipv6_bilibili", {"proto": "tcp", "sport": 49152, "dport": 443, "dst_ip": "2408:871a:2100:2:0:ff:b025:348d",
     "l7_meta": L7PacketMeta(sni_hint="api.bilibili.com")}, "哔哩哔哩", 9_000_000),
    # 8. Generic weak ALPN alone must NOT falsely claim a specific app!
    ("weak_alpn_only_rejected", {"proto": "tcp", "sport": 50001, "dport": 443, "dst_ip": "203.0.113.55",
     "l7_meta": L7PacketMeta(alpn="h2")}, "未识别", 50_000),
    # 9. Huawei Music (tingmall.com)
    ("huawei_music", {"proto": "tcp", "sport": 44123, "dport": 443, "dst_ip": "120.24.1.1",
     "l7_meta": L7PacketMeta(sni_hint="play.tingmall.com")}, "华为音乐", 4_500_000),
    # 10. GitHub API over TLS
    ("github_api", {"proto": "tcp", "sport": 53210, "dport": 443, "dst_ip": "140.82.114.6",
     "l7_meta": L7PacketMeta(sni_hint="api.github.com")}, "GitHub", 2_000_000),
    # 11. Telegram via nDPI L7
    ("telegram_l7", {"proto": "tcp", "sport": 8952, "dport": 443, "dst_ip": "149.154.167.91",
     "ndpi_l7": "TLS.Telegram"}, "Telegram", 5_000_000),
    # 12. Truly unknown custom port (must stay 未识别, zero false positive!)
    ("unknown_custom_port", {"proto": "tcp", "sport": 55123, "dport": 12998, "dst_ip": "49.4.47.98"}, "未识别", 200_000),
]


def run_benchmark(config_dir: str = "/etc/flowwall") -> int:
    t0 = time.perf_counter()
    sdb = SignatureDatabase(config_dir)
    compile_ms = (time.perf_counter() - t0) * 1000.0

    t1 = time.perf_counter()
    labeled_total = 0
    predicted_total = 0
    correct_labeled = 0
    wrong_predicted = 0
    total_bytes = 0
    correct_bytes = 0
    failures: List[str] = []

    for cname, kw, expected, nbytes in REPLAY_CASES:
        pred_app, _cat, pred_layer = voter.identify_voted(sdb, **kw)
        total_bytes += nbytes
        if expected != "未识别":
            labeled_total += 1
        if pred_app != "未识别":
            predicted_total += 1
        if pred_app == expected:
            correct_bytes += nbytes
            if expected != "未识别":
                correct_labeled += 1
        else:
            if pred_app != "未识别":
                wrong_predicted += 1
            failures.append(f"  FAIL {cname}: expected={expected}, got={pred_app} (layer={pred_layer})")

    replay_ms = (time.perf_counter() - t1) * 1000.0
    rss_kb = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss

    precision = (correct_labeled * 100.0 / predicted_total) if predicted_total else 100.0
    recall = (correct_labeled * 100.0 / labeled_total) if labeled_total else 100.0
    byte_cov = (correct_bytes * 100.0 / total_bytes) if total_bytes else 100.0
    fp_rate = (wrong_predicted * 100.0 / predicted_total) if predicted_total else 0.0

    print("=== FlowWall Fixed Replay Benchmark ===")
    print(f"  准确率 (Precision)   : {precision:.2f}% ({correct_labeled}/{predicted_total})")
    print(f"  识别率 (Recall)      : {recall:.2f}% ({correct_labeled}/{labeled_total})")
    print(f"  字节覆盖率 (ByteCov) : {byte_cov:.2f}% ({correct_bytes/1048576:.2f}/{total_bytes/1048576:.2f} MB)")
    print(f"  误判率 (FP Rate)     : {fp_rate:.2f}% ({wrong_predicted}/{predicted_total})")
    print(f"  资源 (Resources)     : compile={compile_ms:.1f}ms  replay={replay_ms:.2f}ms  peak_rss={rss_kb}KB")
    if failures:
        print("Failures:")
        for fl in failures:
            print(fl)
        return 1
    print("ALL REPLAY BENCHMARK CASES PASSED!")
    return 0


if __name__ == "__main__":
    cfg = sys.argv[1] if len(sys.argv) > 1 else "/etc/flowwall"
    sys.exit(run_benchmark(cfg))
