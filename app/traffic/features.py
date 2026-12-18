"""Feature definitions shared by training (ml/train.py) and live capture.

The deployed model only uses features our own packet-level flow builder
(app/traffic/flows.py) can compute *the same way CICFlowMeter did* when it
made CICIDS2017. We deliberately drop:
  * the TCP flag counters: in CICIDS2017 they are 0/1 values produced by a
    known CICFlowMeter bug (e.g. 'Fwd PSH Flags' mirrors the SYN count),
  * aggregate packet-length stats ('Packet Length Mean', 'Average Packet Size'
    ...) which include an off-by-one extra sample in that tool,
  * bulk/subflow/active-idle features that are constant or ill-defined here.
ml/train.py measures what dropping them costs.
"""
from __future__ import annotations

LIVE_FEATURES: list[str] = [
    "Flow Duration",
    "Total Fwd Packets",
    "Total Backward Packets",
    "Total Length of Fwd Packets",
    "Total Length of Bwd Packets",
    "Fwd Packet Length Max",
    "Fwd Packet Length Min",
    "Fwd Packet Length Mean",
    "Fwd Packet Length Std",
    "Bwd Packet Length Max",
    "Bwd Packet Length Min",
    "Bwd Packet Length Mean",
    "Bwd Packet Length Std",
    "Flow Bytes/s",
    "Flow Packets/s",
    "Flow IAT Mean",
    "Flow IAT Std",
    "Flow IAT Max",
    "Flow IAT Min",
    "Fwd IAT Total",
    "Fwd IAT Mean",
    "Fwd IAT Std",
    "Fwd IAT Max",
    "Fwd IAT Min",
    "Bwd IAT Total",
    "Bwd IAT Mean",
    "Bwd IAT Std",
    "Bwd IAT Max",
    "Bwd IAT Min",
    "Fwd Header Length",
    "Bwd Header Length",
    "Fwd Packets/s",
    "Bwd Packets/s",
    "Down/Up Ratio",
    "Init_Win_bytes_forward",
    "Init_Win_bytes_backward",
    "act_data_pkt_fwd",
    "min_seg_size_forward",
]

LABEL_INFO: dict[str, dict[str, str]] = {
    "BENIGN": {"name": "Normal", "desc": "Ordinary traffic."},
    "DoS": {"name": "Denial of service",
            "desc": "Floods a service to exhaust it (Hulk, GoldenEye, Slowloris, Slowhttptest)."},
    "PortScan": {"name": "Port scan", "desc": "Probing many ports to map what a host exposes."},
    "BruteForce": {"name": "Brute force", "desc": "Repeated login attempts against FTP/SSH."},
    "WebAttack": {"name": "Web attack", "desc": "SQL injection, XSS or brute force against a web app."},
    "Bot": {"name": "Botnet", "desc": "A compromised host talking to its command-and-control server."},
    "Infiltration": {"name": "Infiltration", "desc": "An attacker inside the network, moving out from a victim."},
}

# Column names produced by newer CICFlowMeter builds → CICIDS2017 names,
# so people can upload CSVs straight from the tool.
ALIASES: dict[str, str] = {
    "Flow Duration": "Flow Duration",
    "Tot Fwd Pkts": "Total Fwd Packets",
    "Total Fwd Packet": "Total Fwd Packets",
    "Tot Bwd Pkts": "Total Backward Packets",
    "Total Bwd packets": "Total Backward Packets",
    "TotLen Fwd Pkts": "Total Length of Fwd Packets",
    "Total Length of Fwd Packet": "Total Length of Fwd Packets",
    "TotLen Bwd Pkts": "Total Length of Bwd Packets",
    "Total Length of Bwd Packet": "Total Length of Bwd Packets",
    "Fwd Pkt Len Max": "Fwd Packet Length Max",
    "Fwd Pkt Len Min": "Fwd Packet Length Min",
    "Fwd Pkt Len Mean": "Fwd Packet Length Mean",
    "Fwd Pkt Len Std": "Fwd Packet Length Std",
    "Bwd Pkt Len Max": "Bwd Packet Length Max",
    "Bwd Pkt Len Min": "Bwd Packet Length Min",
    "Bwd Pkt Len Mean": "Bwd Packet Length Mean",
    "Bwd Pkt Len Std": "Bwd Packet Length Std",
    "Flow Byts/s": "Flow Bytes/s",
    "Flow Pkts/s": "Flow Packets/s",
    "Fwd IAT Tot": "Fwd IAT Total",
    "Bwd IAT Tot": "Bwd IAT Total",
    "Fwd Header Len": "Fwd Header Length",
    "Bwd Header Len": "Bwd Header Length",
    "Fwd Pkts/s": "Fwd Packets/s",
    "Bwd Pkts/s": "Bwd Packets/s",
    "Down/Up Ratio": "Down/Up Ratio",
    "Init Fwd Win Byts": "Init_Win_bytes_forward",
    "FWD Init Win Bytes": "Init_Win_bytes_forward",
    "Init Bwd Win Byts": "Init_Win_bytes_backward",
    "Bwd Init Win Bytes": "Init_Win_bytes_backward",
    "Fwd Act Data Pkts": "act_data_pkt_fwd",
    "Fwd Seg Size Min": "min_seg_size_forward",
    "Label": "Label",
}


def canonical_column(name: str) -> str:
    n = name.strip()
    return ALIASES.get(n, n)
