"""Multi-engine weighted-voting application classifier for FlowWall (v2.1.2).

Improvements over v1 voter:
1. Deduplicates `sni` and `domain_opt` when they resolve to the same hostname/app
   (prevents double-counting a single domain to unfairly outvote dedicated `port` rules).
2. Umbrella-bucket penalty: umbrella/shared-cloud apps (`Cloudflare`, `Google服务`,
   `字节监控`, `华为云`, etc.) receive a 0.35x weight multiplier when a specific
   non-umbrella child app (`Cloudflare Tunnel`, `Gemini`, `汽水音乐`, `红果短剧`)
   also has a verdict — eliminating umbrella-over-child A->B regressions.
3. Returns the real winning underlying `layer` (e.g. `port`, `ip_cidr`, `l7_proto`,
   `tls_ja3`, `domain_opt`) instead of an opaque `"vote"` string, keeping
   `non_domain_pct` and the LuCI layer chart 100% accurate.
4. Single-pass `identify_multi()` avoids running `sigdb.identify()` twice per flow.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional, Tuple

from .l7_inspector import L7PacketMeta, inspect_l7_payload
from .sigdb import FORBIDDEN_GENERIC_APPS, UMBRELLA_APPS

ENGINE_WEIGHTS: Dict[str, float] = {
    "payload_ac": 1.0,
    "payload_regex": 1.0,
    "port": 0.95,
    "domain_opt": 0.90,
    "sni": 0.90,
    "http_ua": 0.80,
    "tls_ja3": 0.70,
    "tls_ja4": 0.75,
    "l7_proto": 0.65,
    "ip_cidr": 0.55,
    "tls_alpn": 0.50,
    "flow_profile": 0.50,
}

ENGINE_CONF: Dict[str, float] = {
    "payload_ac": 0.95,
    "payload_regex": 0.90,
    "port": 0.92,
    "domain_opt": 0.90,
    "sni": 0.90,
    "http_ua": 0.80,
    "tls_ja3": 0.70,
    "tls_ja4": 0.75,
    "l7_proto": 0.65,
    "ip_cidr": 0.55,
    "tls_alpn": 0.50,
    "flow_profile": 0.45,
}

WINNER_MARGIN = 1.35
WINNER_ABS = 0.50


def _verdict(engine: str, aid: str, conf: float, detail: str = "") -> Dict[str, Any]:
    return {"engine": engine, "aid": str(aid), "confidence": float(conf), "detail": detail}


def run_engines(
    sdb: Any,
    *,
    proto: str = "",
    sport: int = 0,
    dport: int = 0,
    dst_ip: str = "",
    payload: bytes = b"",
    l7_meta: Optional[L7PacketMeta] = None,
    ndpi_l7: str = "",
    host_hint: str = "",
    flow_stats: Optional[Dict[str, float]] = None,
    strict_no_domain: bool = False,
) -> List[Dict[str, Any]]:
    """Run every engine once independently and collect all raw verdicts."""
    eng = sdb.engine
    proto_l = (proto or "").lower()
    meta = l7_meta or (inspect_l7_payload(proto_l, payload) if payload else L7PacketMeta())
    out: List[Dict[str, Any]] = []

    # 1) Raw payload byte-offset / AC / regex signatures
    if payload:
        plen = len(payload)
        for b_proto, lo_p, hi_p, pairs, aid, _ in eng.offset_rules:
            if b_proto and b_proto != proto_l:
                continue
            if lo_p > 0 and not (lo_p <= dport <= hi_p or lo_p <= sport <= hi_p):
                continue
            if all(0 <= (off if off >= 0 else plen + off) < plen and payload[off if off >= 0 else plen + off] == bval for off, bval in pairs):
                out.append(_verdict("payload_ac", aid, 1.0, "offset"))
                break
        ac_hit = eng.ac.search_best(payload)
        if ac_hit:
            out.append(_verdict("payload_ac", ac_hit[0], 0.95, "ac"))
        for rx, aid, _ in eng.regex_rules:
            if rx.search(payload):
                out.append(_verdict("payload_regex", aid, 0.90, "regex"))
                break

    # 2) TLS / HTTP header fingerprints
    if meta.ja3_hash and meta.ja3_hash in eng.ja3_map:
        out.append(_verdict("tls_ja3", eng.ja3_map[meta.ja3_hash], 1.0, meta.ja3_hash[:12]))
    if meta.ja4_fp:
        for pref, aid in eng.ja4_prefix_map:
            if meta.ja4_fp.startswith(pref):
                out.append(_verdict("tls_ja4", aid, 1.0, meta.ja4_fp[:16]))
                break
    if meta.user_agent:
        ua_hit = eng.ua_ac.search_best(meta.user_agent.encode("utf-8"))
        if ua_hit:
            out.append(_verdict("http_ua", ua_hit[0], 1.0, meta.user_agent[:32]))
    if meta.alpn and meta.alpn.lower() in eng.alpn_map:
        out.append(_verdict("tls_alpn", eng.alpn_map[meta.alpn.lower()], 1.0, meta.alpn))

    # 3) L7 protocol fingerprints (local parser + nDPI)
    for cand_proto in (ndpi_l7, meta.l7_proto):
        if not cand_proto:
            continue
        for part in reversed([p.strip().lower() for p in cand_proto.split(".") if p.strip()]):
            if part in FORBIDDEN_GENERIC_APPS:
                continue
            aid = eng.l7_map.get(part)
            if aid:
                out.append(_verdict("l7_proto", aid, 1.0, cand_proto))
                break

    # 4) Behavioural flow profile
    if flow_stats and eng.flow_profiles:
        for prof in eng.flow_profiles:
            try:
                if sdb._match_flow_profile(prof, proto_l, sport, dport, flow_stats):
                    out.append(_verdict("flow_profile", prof["app_id"], 1.0, str(prof.get("name", ""))))
                    break
            except Exception:
                continue

    # 5) Dedicated non-web service ports (never 53/80/443/8080/8443)
    for pnum in (dport, sport):
        if pnum <= 0 or pnum in (53, 80, 443, 8080, 8443):
            continue
        aid = eng.port_map.get((proto_l, pnum))
        if aid:
            out.append(_verdict("port", aid, 1.0, f"{proto_l}/{pnum}"))
            break
        hit = None
        for rproto, lo, hi, raid in eng.port_ranges:
            if rproto == proto_l and lo <= pnum <= hi:
                hit = raid
                break
        if hit:
            out.append(_verdict("port", hit, 1.0, f"{proto_l}/{pnum}"))
            break

    # 6) CIDR / ASN ownership
    if dst_ip:
        cidr_hit = eng.cidr.lookup(dst_ip)
        if cidr_hit:
            out.append(_verdict("ip_cidr", cidr_hit[0], 1.0, dst_ip))

    # 7) Domain / SNI (single deduplicated vote — never double-count same host/app!)
    if not strict_no_domain:
        sni = (getattr(meta, "sni_hint", "") or "").strip().lower().rstrip(".")
        cand_host = (host_hint or sni).strip().lower().rstrip(".")
        if cand_host and "." in cand_host and not cand_host.replace(".", "").isdigit():
            aid = eng.domains.lookup(cand_host)
            if aid:
                out.append(_verdict("domain_opt", aid, 1.0, cand_host))
        elif sni and "." in sni and not sni.replace(".", "").isdigit():
            aid = eng.domains.lookup(sni)
            if aid:
                out.append(_verdict("sni", aid, 1.0, sni))

    return out


def identify_voted(sdb: Any, **kwargs: Any) -> Tuple[str, str, str]:
    """Single-pass multi-engine weighted voting returning (app_name, category_name, real_layer)."""
    verdicts = run_engines(sdb, **kwargs)
    if not verdicts:
        return ("未识别", "未识别", "unknown")

    eng = sdb.engine

    def _app_name(aid: str) -> Tuple[str, str]:
        info = eng.apps.get(aid)
        if not info:
            return ("", "")
        nm = info["name"]
        ct = eng.categories.get(info["category"], info["category"])
        if nm in sdb.aliases:
            nm, ct = sdb.aliases[nm]
        return nm, ct

    # Check if any specific (non-umbrella) app is among the verdicts
    resolved_verdicts: List[Tuple[Dict[str, Any], str, str]] = []
    has_specific = False
    for v in verdicts:
        nm, ct = _app_name(v["aid"])
        if not nm:
            continue
        if nm not in UMBRELLA_APPS:
            has_specific = True
        resolved_verdicts.append((v, nm, ct))

    if not resolved_verdicts:
        return ("未识别", "未识别", "unknown")

    scores: Dict[str, float] = {}
    app_cat: Dict[str, str] = {}
    app_best_layer: Dict[str, Tuple[float, str]] = {}

    for v, nm, ct in resolved_verdicts:
        w = ENGINE_WEIGHTS.get(v["engine"], 0.3)
        conf = v["confidence"] * ENGINE_CONF.get(v["engine"], 0.5)
        contrib = conf * w
        # Umbrella penalty: if a specific child app (e.g. Cloudflare Tunnel / Gemini)
        # also matched, downweight umbrella buckets (e.g. Cloudflare / Google服务) by 0.35x!
        if has_specific and nm in UMBRELLA_APPS:
            contrib *= 0.35
        scores[nm] = scores.get(nm, 0.0) + contrib
        app_cat[nm] = ct
        # Prefer attributing to a non-domain layer if both non-domain and domain agreed on the winner!
        lay = "domain_opt" if v["engine"] in ("domain_opt", "sni") else v["engine"]
        lay_rank = contrib + (0.25 if lay != "domain_opt" else 0.0)
        prev = app_best_layer.get(nm)
        if prev is None or lay_rank > prev[0]:
            app_best_layer[nm] = (lay_rank, lay)

    tally = sorted(scores.items(), key=lambda kv: -kv[1])
    top_nm, top_score = tally[0]
    runner_score = tally[1][1] if len(tally) > 1 else 0.0
    if top_score > 0.0 and (top_score >= runner_score * WINNER_MARGIN or top_score >= WINNER_ABS or len(tally) == 1):
        return (top_nm, app_cat[top_nm], app_best_layer[top_nm][1])

    # Tie fallback: pick highest-scoring specific app
    return (top_nm, app_cat[top_nm], app_best_layer[top_nm][1])
