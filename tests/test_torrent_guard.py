"""Unit tests for files/torrent-guard.py (stdlib only): python3 -m unittest discover tests"""
import importlib.util
import hmac
import struct
import tempfile
from unittest.mock import patch
import pathlib
import unittest

SCRIPT = pathlib.Path(__file__).resolve().parent.parent / "files" / "torrent-guard.py"
spec = importlib.util.spec_from_file_location("torrent_guard", SCRIPT)
tg = importlib.util.module_from_spec(spec)
spec.loader.exec_module(tg)


class ObservationTest(unittest.TestCase):
    raw = bytes(range(20))
    key = bytes(range(32))
    hello = tg.HANDSHAKE + bytes(8) + raw + bytes(20)

    def test_tracker_and_handshake(self):
        self.assertEqual(tg.identify(self.hello, False), ("bt", self.raw))
        self.assertEqual(tg.identify(b"\1" + bytes(19) + self.hello, True), ("bt", self.raw))
        query = b"GET /announce?info_hash=" + tg.urllib.parse.quote_from_bytes(self.raw).encode() + b" HTTP/1.1\r\n"
        self.assertEqual(tg.identify(query, False), ("http", self.raw))
        announce = bytes(8) + struct.pack("!II", 1, 123) + self.raw + bytes(60) + b"\x1a\xe1"
        self.assertEqual(tg.identify(announce, True), ("udp", self.raw))
        self.assertIsNone(tg.identify(self.hello[:48], False))
        self.assertIsNone(tg.identify(announce[:36], True))

    def test_dht_requires_query_with_top_level_arguments(self):
        for method in (b"get_peers", b"announce_peer"):
            query = (b"d1:ad2:id20:" + bytes(20) + b"9:info_hash20:" + self.raw +
                     b"e1:q%d:" % len(method) + method + b"1:t2:ab1:y1:qe")
            self.assertEqual(tg.identify(query, True), (method.decode(), self.raw))
            self.assertIsNone(tg.identify(query[:-1], True))
            self.assertIsNone(tg.identify(query[:-2] + b"re", True))
            nested = query.replace(b"9:info_hash", b"1:xd9:info_hash").replace(b"e1:q", b"ee1:q")
            self.assertIsNone(tg.identify(nested, True))
        self.assertIsNone(tg.identify(b"d" * 1536, True))

    def test_peer_and_digest_only(self):
        packet = bytearray(40) + self.hello
        packet[0], packet[9], packet[32] = 69, 6, 80
        packet[2:4] = len(packet).to_bytes(2, "big")
        packet[12:16] = bytes([10, 0, 0, 2])
        self.assertIsNone(tg.observation(bytes(packet), {}, self.key))
        event = tg.observation(bytes(packet), {"10.0.0.2": "peer"}, self.key)
        self.assertEqual(event, ("peer", "bt", hmac.digest(self.key, self.raw, "sha256").hex()))
        with tempfile.TemporaryDirectory() as root, patch.object(tg, "LOCK", root + "/lock"), \
                patch.object(tg, "HASH_QUEUE", root + "/queue"):
            tg.flush_observations({event: 10}, 10)
            tg.flush_observations({event: 20}, 20)
            self.assertEqual(tg.observations(20), [[*event, 20]])
            self.assertEqual(tg.observations(20 + 7 * 86400), [])


class RulePlanTest(unittest.TestCase):
    def signature_rules(self, mode):
        _, chains = tg.rule_plan(mode)
        subs = {tg.sub_chain(kind) for kind in tg.KINDS}
        return [r for r in chains[tg.CHAIN] if r[-1] in subs]

    def test_one_rule_per_signature(self):
        for mode in ("monitor", "block"):
            self.assertEqual(len(self.signature_rules(mode)), len(tg.SIGNATURES))

    def test_signatures_goto_sub_chain(self):
        # -j would come back to TORRENT_GUARD after RETURN and let the next signature
        # count the same packet again (a DHT get_peers query matches two rules)
        for mode in ("monitor", "block"):
            for rule in self.signature_rules(mode):
                self.assertEqual(rule[-2], "-g", rule)

    def test_sub_chain_counts_then_returns_in_monitor(self):
        _, chains = tg.rule_plan("monitor")
        for kind in tg.KINDS:
            rules = chains[tg.sub_chain(kind)]
            self.assertEqual(rules[-1][-2:], ["-j", "RETURN"])
            self.assertNotIn("DROP", sum(rules, []))

    def test_version_tag_changes_with_rules(self):
        self.assertNotEqual(tg.rule_plan("monitor")[0], tg.rule_plan("block")[0])

    def test_only_peer_handshakes_mark_monitor_flows(self):
        _, chains = tg.rule_plan("monitor")
        for kind in tg.KINDS:
            self.assertEqual(["-j", "CONNMARK", "--or-mark", hex(tg.PEER_BIT)]
                             in chains[tg.sub_chain(kind)], kind in ("bt", "utp"))
        self.assertFalse(int(tg.MARK, 16) & tg.PEER_BIT)


class ConntrackTest(unittest.TestCase):
    def test_large_report_keeps_real_pair_within_limit(self):
        entry = {"pubkey": "A" * 44, "hits": {"bt": 50}, "samples": 32,
                 "first_seen": 10**9, "last_seen": 10**9 + 60,
                 "up_bytes": 10000000000, "down_bytes": 20000000000,
                 "fan_pairs": [[100 + i, 200 - i] for i in range(32)],
                 **{"max_" + m: 500 for m in tg.METRICS}}
        body = {"entries": [dict(entry) for _ in range(5000)]}
        data = tg.encode_report(body)
        self.assertLess(len(data), 2 * 1024**2)
        self.assertIn(body["entries"][0]["fan_pairs"][0], entry["fan_pairs"])

    def test_marked_deltas_and_reset(self):
        def sample(old, up, down):
            line = (f"tcp 6 300 ESTABLISHED src=10.8.0.2 dst=192.0.2.1 sport=5000 dport=6881 "
                    f"packets=2 bytes={up} src=192.0.2.1 dst=192.0.2.2 sport=6881 dport=5000 "
                    f"packets=2 bytes={down} [ASSURED] mark=")
            new = {}
            stats = tg.parse_conntrack(line + str(tg.PEER_BIT | 4) + "\n" + line + "0",
                                       {"10.8.0.2": "key"}, old, new)
            row = stats["10.8.0.2"]
            return new, (row["up_bytes"], row["down_bytes"])
        old, volumes = sample({}, 100, 1000)
        self.assertEqual(volumes, (100, 1000))
        new, volumes = sample(old, 110, 1500)
        self.assertEqual(volumes, (10, 500))
        self.assertEqual(sample(new, 110, 1500)[1], (0, 0))
        self.assertEqual(sample(new, 30, 50)[1], (30, 50))

    def test_merge_keeps_simultaneous_pairs(self):
        entries = {}
        for h, p in ((50, 2), (20, 20), (10, 1)):
            tg.merge(entries, {"ip": "key"}, {"ip": {"fan_hosts": h, "fan_ports": p,
                     "down_bytes": 100}}, {}, 1)
        self.assertEqual(entries["key"]["fan_pairs"], [[20, 20], [50, 2]])
        self.assertEqual(entries["key"]["down_bytes"], 300)

    def test_fanout_skips_common_ports(self):
        lines = "\n".join([
            "tcp 6 300 ESTABLISHED src=10.8.0.2 dst=1.1.1.1 sport=5000 dport=443 src=1.1.1.1 dst=9.9.9.9 sport=443 dport=5000",
            "udp 17 30 src=10.8.0.2 dst=2.2.2.2 sport=6881 dport=51413 src=2.2.2.2 dst=9.9.9.9 sport=51413 dport=6881",
            "udp 17 30 src=10.8.0.2 dst=3.3.3.3 sport=6881 dport=6881 src=3.3.3.3 dst=9.9.9.9 sport=6881 dport=6881",
            "udp 17 30 src=10.8.0.9 dst=4.4.4.4 sport=1 dport=2 src=4.4.4.4 dst=9.9.9.9 sport=2 dport=1",
        ])
        stats = tg.parse_conntrack(lines, {"10.8.0.2": "key"})
        self.assertEqual(stats, {"10.8.0.2": {"flows": 3, "dsts": 3, "udp_hi": 2,
                                              "fan_hosts": 2, "fan_ports": 2}})


if __name__ == "__main__":
    unittest.main()
