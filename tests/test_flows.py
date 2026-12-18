from app.traffic.features import LIVE_FEATURES
from app.traffic.flows import ACK, FIN, PSH, RST, SYN, FlowTracker, Packet


def tcp(ts, src, dst, sport, dport, payload=0, flags=ACK, window=29200, header=20):
    return Packet(ts, src, dst, sport, dport, 6, payload, header, flags, window)


def collect():
    out = []
    return out, FlowTracker(out.append, idle_timeout=10, active_timeout=120)


def test_tcp_session_features_match_cicflowmeter_semantics():
    flows, t = collect()
    c, s = ("198.51.100.7", 51000), ("192.0.2.10", 443)
    t.process(tcp(0.000, c[0], s[0], c[1], s[1], flags=SYN, window=64240, header=32))
    t.process(tcp(0.010, s[0], c[0], s[1], c[1], flags=SYN | ACK, window=65160, header=32))
    t.process(tcp(0.020, c[0], s[0], c[1], s[1], header=20))
    t.process(tcp(0.030, c[0], s[0], c[1], s[1], payload=300, flags=PSH | ACK))
    t.process(tcp(0.050, s[0], c[0], s[1], c[1], payload=1200, flags=PSH | ACK))
    t.process(tcp(0.060, c[0], s[0], c[1], s[1], flags=FIN | ACK))
    assert not flows
    t.process(tcp(0.070, s[0], c[0], s[1], c[1], flags=FIN | ACK))
    assert len(flows) == 1
    f = flows[0]
    feats = f.features()
    assert set(LIVE_FEATURES) == set(feats)
    assert f.closed_reason == "fin"
    assert feats["Flow Duration"] == 70_000  # microseconds
    assert feats["Total Fwd Packets"] == 4 and feats["Total Backward Packets"] == 3
    assert feats["Total Length of Fwd Packets"] == 300
    assert feats["Total Length of Bwd Packets"] == 1200
    assert feats["Fwd Packet Length Max"] == 300 and feats["Fwd Packet Length Min"] == 0
    assert feats["Init_Win_bytes_forward"] == 64240
    assert feats["Init_Win_bytes_backward"] == 65160
    assert feats["act_data_pkt_fwd"] == 1
    assert feats["min_seg_size_forward"] == 20
    assert feats["Fwd Header Length"] == 32 + 20 + 20 + 20
    assert feats["Down/Up Ratio"] == 0  # 3 // 4
    assert abs(feats["Flow IAT Max"] - 20_000) < 1e-6
    assert abs(feats["Flow Bytes/s"] - 1500 / 0.07) < 1e-6


def test_rst_ends_flow_immediately():
    flows, t = collect()
    t.process(tcp(0, "203.0.113.5", "192.0.2.10", 40000, 22, flags=SYN, window=1024, header=24))
    t.process(tcp(0.0001, "192.0.2.10", "203.0.113.5", 22, 40000, flags=RST | ACK, window=0))
    assert len(flows) == 1 and flows[0].closed_reason == "rst"
    assert flows[0].features()["Total Backward Packets"] == 1


def test_idle_timeout_and_udp():
    flows, t = collect()
    t.process(Packet(0, "10.0.0.2", "1.1.1.1", 5353, 53, 17, 40, 8))
    t.process(Packet(0.02, "1.1.1.1", "10.0.0.2", 53, 5353, 17, 120, 8))
    t.expire(5)
    assert not flows
    t.expire(11)
    assert len(flows) == 1
    feats = flows[0].features()
    assert feats["Init_Win_bytes_forward"] == -1 and feats["min_seg_size_forward"] == 8


def test_single_packet_flow_has_no_division_errors():
    flows, t = collect()
    t.process(tcp(0, "203.0.113.9", "192.0.2.10", 1234, 80, flags=SYN))
    t.flush()
    feats = flows[0].features()
    assert feats["Flow Duration"] == 0 and feats["Flow Bytes/s"] == 0 and feats["Fwd IAT Std"] == 0


def test_scapy_packets_parse_into_flows():
    from scapy.layers.inet import IP, TCP

    from app.traffic.capture import parse

    flows, t = collect()
    pkts = [
        IP(src="198.51.100.1", dst="192.0.2.10") / TCP(sport=5000, dport=80, flags="S", window=8192),
        IP(src="192.0.2.10", dst="198.51.100.1") / TCP(sport=80, dport=5000, flags="SA", window=29200),
        IP(src="198.51.100.1", dst="192.0.2.10") / TCP(sport=5000, dport=80, flags="PA") / (b"GET / HTTP/1.1\r\n\r\n"),
    ]
    for i, p in enumerate(pkts):
        p = IP(bytes(p))  # serialise so len/ihl/dataofs are filled in
        p.time = 100 + i * 0.01
        t.process(parse(p))
    t.flush()
    feats = flows[0].features()
    assert feats["Total Length of Fwd Packets"] == len(b"GET / HTTP/1.1\r\n\r\n")
    assert feats["Init_Win_bytes_forward"] == 8192
    assert feats["Init_Win_bytes_backward"] == 29200
