"""AF_PACKET passive Layer-7 handshake sniffer for FlowWall.

Captures the first payload bytes of new flows on the LAN bridge (pure stdlib,
no tcpdump/libpcap dependency) and extracts TLS ClientHello (JA3/JA4/ALPN/SNI),
HTTP request headers (Host / User-Agent / Content-Type), QUIC, STUN, WireGuard,
BitTorrent handshake and RTP hints via `l7_inspector.inspect_l7_payload`.

Results are shared with the main daemon through a plain dict keyed by the
conntrack flow key `(src, dst, sport, dport, proto)`.
"""

from __future__ import annotations

import ipaddress
import socket
import struct
import threading
import time
from typing import Any, Dict, Tuple

from .l7_inspector import L7PacketMeta, inspect_l7_payload

ETH_P_ALL = 0x0003
MAX_PAYLOAD = 1536
_VLAN_TPIDS = (0x8100, 0x88A8, 0x9100)


class L7Sniffer(threading.Thread):
    """Background thread: raw-socket capture -> L7PacketMeta cache."""

    def __init__(
        self,
        iface: str = "br-lan",
        store: Dict[Any, Tuple[L7PacketMeta, float]] | None = None,
        ttl: float = 180.0,
        max_flows: int = 8192,
    ) -> None:
        super().__init__(daemon=True, name="flowwall-l7")
        self.iface = iface
        self.store: Dict[Any, Tuple[L7PacketMeta, float]] = store if store is not None else {}
        self.ttl = float(ttl)
        self.max_flows = int(max_flows)
        self._stop_evt = threading.Event()
        self.packets = 0
        self.metas = 0
        self.failed = ""
        self._last_prune = 0.0

    def stop(self) -> None:
        self._stop_evt.set()

    def run(self) -> None:  # noqa: D401
        try:
            sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(ETH_P_ALL))
            sock.bind((self.iface, ETH_P_ALL))
            sock.settimeout(1.0)
        except Exception as exc:  # pragma: no cover - depends on kernel perms
            self.failed = f"{type(exc).__name__}: {exc}"
            return
        try:
            while not self._stop_evt.is_set():
                try:
                    data = sock.recv(65535)
                except socket.timeout:
                    continue
                except OSError:
                    break
                if not data:
                    continue
                self.packets += 1
                try:
                    self._process_frame(data)
                except Exception:
                    continue
        finally:
            try:
                sock.close()
            except Exception:
                pass

    # ---------------- internals ----------------

    def _process_frame(self, data: bytes) -> None:
        n = len(data)
        if n < 34:
            return
        off = 12
        etype = struct.unpack_from("!H", data, off)[0]
        off += 2
        while etype in _VLAN_TPIDS and n >= off + 4:
            etype = struct.unpack_from("!H", data, off + 2)[0]
            off += 4
        if etype == 0x0800:
            ver = data[off] >> 4
            if ver != 4 or n < off + 20:
                return
            ihl = (data[off] & 0x0F) * 4
            tot_len = struct.unpack_from("!H", data, off + 2)[0]
            ip_proto = data[off + 9]
            src = str(ipaddress.ip_address(data[off + 12 : off + 16]))
            dst = str(ipaddress.ip_address(data[off + 16 : off + 20]))
            l4 = off + ihl
            end = min(n, off + tot_len)
        elif etype == 0x86DD:
            if n < off + 40:
                return
            ip_proto = data[off + 6]
            plen = struct.unpack_from("!H", data, off + 4)[0]
            src = str(ipaddress.ip_address(data[off + 8 : off + 24]))
            dst = str(ipaddress.ip_address(data[off + 24 : off + 40]))
            l4 = off + 40
            end = min(n, off + 40 + plen)
        else:
            return

        if ip_proto == 6:
            proto = "tcp"
            if n < l4 + 20:
                return
            sport, dport = struct.unpack_from("!HH", data, l4)
            doff = (data[l4 + 12] >> 4) * 4
            if doff < 20:
                return
            poff = l4 + doff
        elif ip_proto == 17:
            proto = "udp"
            if n < l4 + 8:
                return
            sport, dport = struct.unpack_from("!HH", data, l4)
            poff = l4 + 8
        else:
            return
        if end <= poff:
            return

        payload = bytes(data[poff : min(end, poff + MAX_PAYLOAD)])
        if not payload:
            return

        key = (src, dst, sport, dport, proto)
        prev = self.store.get(key)
        if prev is not None and prev[0].l7_proto:
            return  # already fingerprinted this flow

        meta = inspect_l7_payload(proto, payload)
        if not (meta.l7_proto or meta.ja3_hash or meta.ja4_fp or meta.alpn or meta.sni_hint or meta.user_agent):
            return

        now = time.time()
        # keep the richer of old/new meta (e.g. QUIC then HTTP on same 5-tuple)
        if prev is not None:
            old = prev[0]
            if not meta.sni_hint and old.sni_hint:
                meta.sni_hint = old.sni_hint
        self.store[key] = (meta, now)
        self.metas += 1
        if len(self.store) > self.max_flows or now - self._last_prune > 30.0:
            self._prune(now)

    def _prune(self, now: float) -> None:
        self._last_prune = now
        cutoff = now - self.ttl
        dead = [k for k, v in self.store.items() if v[1] < cutoff]
        for k in dead:
            self.store.pop(k, None)
        if len(self.store) > self.max_flows:
            ordered = sorted(self.store.items(), key=lambda kv: kv[1][1])
            drop = len(ordered) - self.max_flows
            for k, _ in ordered[:drop]:
                self.store.pop(k, None)
