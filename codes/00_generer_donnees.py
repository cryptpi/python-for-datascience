"""Génère un jeu synthétique propre `flows_clean.parquet` (sortie du Chapitre 02)
permettant d'exécuter tous les scripts d'EDA et de feature engineering du Chapitre 03.
"""

from pathlib import Path
import numpy as np
import pandas as pd

BASE_DIR = Path(__file__).resolve().parent
OUT_PATH = BASE_DIR / "flows_clean.parquet"


def generate_flows_clean(n_total: int = 30_000, seed: int = 42) -> pd.DataFrame:
    rng = np.random.default_rng(seed)

    # Répartition réaliste des classes (cf. diapo 6 : ~98.42% Benign, 0.85% DDoS, 0.51% PortScan, 0.14% Botnet, 0.08% Exfiltration)
    n_ddos = max(40, round(n_total * 0.0085))
    n_scan = max(40, round(n_total * 0.0051))
    n_bot = max(35, round(n_total * 0.0014))
    n_exfil = max(25, round(n_total * 0.0008))
    n_benign = n_total - (n_ddos + n_scan + n_bot + n_exfil)

    start_ts = pd.Timestamp("2026-11-23 00:00:00", tz="UTC")  # Lundi UTC

    # --- 1. Trafic Benign ---
    # Horaires diurnes plus actifs sur une semaine
    ben_hours = rng.choice(24, size=n_benign, p=_diurnal_probs())
    ben_days = rng.integers(0, 7, size=n_benign)
    ben_secs = rng.integers(0, 3600, size=n_benign)
    ben_ts = start_ts + pd.to_timedelta(ben_days, unit="D") + pd.to_timedelta(ben_hours * 3600 + ben_secs, unit="s")

    ben_subnets = rng.choice(["10.0.10", "10.0.20", "10.0.30"], size=n_benign, p=[0.15, 0.35, 0.50])
    ben_host = rng.integers(10, 60, size=n_benign)
    ben_src = pd.Series([f"{s}.{h}" for s, h in zip(ben_subnets, ben_host)])
    ben_dst = pd.Series([f"198.51.100.{h}" for h in rng.integers(1, 50, size=n_benign)])

    top_ports = [443, 53, 80, 22, 123, 8080, 8443, 993, 25, 3389, 5432, 6379]
    port_probs = [0.46, 0.24, 0.14, 0.05, 0.02, 0.02, 0.02, 0.015, 0.01, 0.01, 0.01, 0.005]
    ben_port = rng.choice(top_ports, size=n_benign, p=port_probs)

    ben_proto = np.where(np.isin(ben_port, [53, 123]), "UDP", "TCP")
    # Quelques flux ICMP bénins
    icmp_mask = rng.random(n_benign) < 0.02
    ben_proto = np.where(icmp_mask, "ICMP", ben_proto)

    svc_map = {443: "TLS", 8443: "TLS", 53: "DNS", 80: "HTTP", 8080: "HTTP", 22: "SSH", 123: "NTP"}
    ben_svc = pd.Series([svc_map.get(int(p), "OTHER") for p in ben_port])
    ben_flags = np.where(ben_proto == "TCP", rng.choice(["ACK", "SYN-ACK", "FIN", "SYN"], size=n_benign, p=[0.6, 0.2, 0.15, 0.05]), "NONE")

    ben_dur = rng.pareto(2.4, size=n_benign) * 55.0 + 3.0
    # Serveurs de sauvegarde (10.0.10.0/24) ont un volume médian plus élevé que les postes RH (10.0.30.0/24)
    scale_sent = np.where(ben_subnets == "10.0.10", 12_000.0, 1_100.0)
    ben_sent = (rng.pareto(1.8, size=n_benign) + 0.3) * scale_sent
    ben_recv = (rng.pareto(1.6, size=n_benign) + 0.5) * 4_500.0

    ben_domains = ["uit.ac.ma", "mail.google.com", "cdn-static-01.net", "api.github.com", "ubuntu.com"]
    ben_qname = np.where(ben_port == 53, rng.choice(ben_domains, size=n_benign), "")

    ben_df = pd.DataFrame({
        "timestamp": ben_ts,
        "src_ip": ben_src,
        "dst_ip": ben_dst,
        "dst_port": ben_port,
        "protocol": ben_proto,
        "service": ben_svc,
        "tcp_flags": ben_flags,
        "duration_ms": np.round(ben_dur, 2),
        "bytes_sent": np.round(ben_sent).astype(int),
        "bytes_recv": np.round(ben_recv).astype(int),
        "qname": ben_qname,
        "label": "Benign",
    })

    # --- 2. DDoS (rafale UDP courte et massive) ---
    ddos_burst_start = start_ts + pd.Timedelta(days=2, hours=3, minutes=15)  # Mercredi 03h15 UTC
    ddos_ts = ddos_burst_start + pd.to_timedelta(rng.uniform(0, 300, size=n_ddos), unit="s")
    ddos_df = pd.DataFrame({
        "timestamp": ddos_ts,
        "src_ip": [f"203.0.113.{i}" for i in rng.integers(1, 25, size=n_ddos)],
        "dst_ip": "198.51.100.10",
        "dst_port": rng.choice([80, 443, 53], size=n_ddos),
        "protocol": "UDP",
        "service": "OTHER",
        "tcp_flags": "NONE",
        "duration_ms": np.round(rng.uniform(0.1, 2.0, size=n_ddos), 2),  # Très court -> paradoxe de Simpson
        "bytes_sent": np.round(rng.pareto(1.5, size=n_ddos) * 180_000 + 80_000).astype(int),
        "bytes_recv": rng.integers(0, 200, size=n_ddos),
        "qname": "",
        "label": "DDoS",
    })

    # --- 3. PortScan (scan vertical 10.0.4.99 + sweep horizontal 10.0.2.15 + recon 192.168.1.44 + SSH dimanche nuit) ---
    n_vert = n_scan // 2
    n_sweep = n_scan // 4
    n_ssh = n_scan - n_vert - n_sweep

    vert_ts = start_ts + pd.Timedelta(days=1, hours=14) + pd.to_timedelta(np.sort(rng.uniform(0, 45, n_vert)), unit="s")
    vert_df = pd.DataFrame({
        "timestamp": vert_ts,
        "src_ip": "10.0.4.99",
        "dst_ip": "198.51.100.20",
        "dst_port": rng.choice(np.arange(1, 6500), size=n_vert, replace=False),
        "protocol": "TCP",
        "service": "OTHER",
        "tcp_flags": "SYN",
        "duration_ms": np.round(rng.uniform(150.0, 450.0, size=n_vert), 2),
        "bytes_sent": rng.integers(54, 74, size=n_vert),
        "bytes_recv": 0,
        "qname": "",
        "label": "PortScan",
    })

    sweep_ts = start_ts + pd.Timedelta(days=3, hours=10) + pd.to_timedelta(np.sort(rng.uniform(0, 30, n_sweep)), unit="s")
    sweep_df = pd.DataFrame({
        "timestamp": sweep_ts,
        "src_ip": "10.0.2.15",
        "dst_ip": [f"10.0.30.{i}" for i in rng.integers(1, 250, size=n_sweep)],
        "dst_port": 445,
        "protocol": "TCP",
        "service": "OTHER",
        "tcp_flags": "SYN",
        "duration_ms": np.round(rng.uniform(180.0, 400.0, size=n_sweep), 2),
        "bytes_sent": rng.integers(58, 70, size=n_sweep),
        "bytes_recv": 0,
        "qname": "",
        "label": "PortScan",
    })

    # Dimanche 00h-04h UTC : anomalie brute-force SSH (diapo 29)
    ssh_ts = start_ts + pd.Timedelta(days=6, hours=1) + pd.to_timedelta(rng.uniform(0, 7200, size=n_ssh), unit="s")
    ssh_df = pd.DataFrame({
        "timestamp": ssh_ts,
        "src_ip": "192.168.1.44",
        "dst_ip": "10.0.10.5",
        "dst_port": 22,
        "protocol": "TCP",
        "service": "SSH",
        "tcp_flags": "SYN",
        "duration_ms": np.round(rng.uniform(200.0, 500.0, size=n_ssh), 2),
        "bytes_sent": rng.integers(60, 120, size=n_ssh),
        "bytes_recv": rng.integers(0, 60, size=n_ssh),
        "qname": "",
        "label": "PortScan",
    })

    # --- 4. Botnet (Beaconing C2 régulier ~60s +/- 5% jitter + domaines DGA + TLS sur port non standard) ---
    jitter = rng.normal(60.0, 2.5, size=n_bot)
    bot_offsets = np.cumsum(np.clip(jitter, 54.0, 66.0))
    bot_ts = start_ts + pd.Timedelta(days=4, hours=2) + pd.to_timedelta(bot_offsets, unit="s")
    dga_domains = [
        "x9k2m7q4p1z8.biz",
        "q7w8e9r1t2y3.info",
        "z4x5c6v7b8n9.xyz",
        "m3n4b5v6c7x8.top",
    ]
    bot_df = pd.DataFrame({
        "timestamp": bot_ts,
        "src_ip": "10.0.30.42",
        "dst_ip": "198.51.100.200",
        "dst_port": rng.choice([4444, 31337, 8080], size=n_bot),
        "protocol": "TCP",
        "service": "TLS",  # TLS sur port non standard (diapo 42)
        "tcp_flags": "ACK",
        "duration_ms": np.round(rng.uniform(650_000, 950_000, size=n_bot), 2),  # Longues sessions TCP
        "bytes_sent": rng.integers(250, 900, size=n_bot),
        "bytes_recv": rng.integers(150, 600, size=n_bot),
        "qname": rng.choice(dga_domains, size=n_bot),
        "label": "Botnet",
    })

    # --- 5. Exfiltration (upload massif depuis un poste RH 10.0.30.0/24 + tunneling DNS) ---
    exfil_ts = start_ts + pd.Timedelta(days=5, hours=22) + pd.to_timedelta(rng.uniform(0, 1800, size=n_exfil), unit="s")
    tunnel_domains = [
        "aGVsbG8tdHVubmVs.a1.b2.c3.d4.evil.com",
        "ZXhmaWx0cmF0aW9u.9f.8a.7c.6b.evil.com",
        "c2VjcmV0ZGF0YTEy.x1.y2.z3.w4.evil.com",
    ]
    exfil_df = pd.DataFrame({
        "timestamp": exfil_ts,
        "src_ip": "10.0.30.18",
        "dst_ip": "203.0.113.77",
        "dst_port": rng.choice([443, 53], size=n_exfil, p=[0.7, 0.3]),
        "protocol": "TCP",
        "service": "TLS",
        "tcp_flags": "ACK",
        "duration_ms": np.round(rng.uniform(700_000, 1_800_000, size=n_exfil), 2),  # Longues sessions TCP
        "bytes_sent": rng.integers(5_000_000, 85_000_000, size=n_exfil),
        "bytes_recv": rng.integers(500, 5_000, size=n_exfil),
        "qname": rng.choice(tunnel_domains, size=n_exfil),
        "label": "Exfiltration",
    })

    df = pd.concat([ben_df, ddos_df, vert_df, sweep_df, ssh_df, bot_df, exfil_df], ignore_index=True)
    df["flow_rate"] = np.round(df["bytes_sent"] / (df["duration_ms"] / 1000.0 + 1e-3), 2)
    df["protocol"] = df["protocol"].astype("category")
    df = df.sample(frac=1.0, random_state=seed).reset_index(drop=True)
    return df


def _diurnal_probs() -> np.ndarray:
    # Heures ouvrées 08h-18h beaucoup plus actives que 00h-05h
    weights = np.array([
        0.5, 0.4, 0.3, 0.3, 0.4, 0.7,
        1.5, 3.0, 6.0, 8.0, 8.5, 8.0,
        6.5, 7.5, 8.5, 8.0, 7.0, 5.5,
        3.5, 2.5, 1.8, 1.2, 0.9, 0.7,
    ])
    return weights / weights.sum()


if __name__ == "__main__":
    df = generate_flows_clean()
    df.to_parquet(OUT_PATH, index=False)
    print(f"Jeu généré : {OUT_PATH} ({len(df)} lignes, {df.shape[1]} colonnes)")
    print(df["label"].value_counts())
