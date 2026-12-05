"""Section 7 : Ingénierie de variables (Feature Engineering) métier cyber (Diapos 39 à 43)."""

from collections import Counter
import math
from pathlib import Path
import numpy as np
import pandas as pd

BASE_DIR = Path(__file__).resolve().parent


# --- Diapo 39 : Ratios, Débits & Asymétrie directionnelle ---
def add_flow_ratios(df: pd.DataFrame) -> pd.DataFrame:
    df = df.copy()
    tot = df["bytes_sent"] + df["bytes_recv"]

    # Toujours +1 au dénominateur (jamais d'inf !)
    df["byte_ratio"] = (df["bytes_sent"] + 1) / (df["bytes_recv"] + 1)
    df["upload_share"] = df["bytes_sent"] / (tot + 1)
    df["bytes_per_ms"] = df["bytes_sent"] / (df["duration_ms"] + 1)
    df["is_syn_only"] = (df["tcp_flags"] == "SYN").astype(int)
    return df


# --- Diapo 40 : Variables par fenêtre glissante (Fan-out) ---
def add_rolling_fanout(df: pd.DataFrame) -> pd.DataFrame:
    # Tri par (src_ip, timestamp) pour aligner l'ordre avec groupby().rolling()
    df = df.sort_values(["src_ip", "timestamp"]).copy()
    g = df.groupby("src_ip").rolling("60s", on="timestamp")

    # Activité strictement causale [t-60s, t]
    df["flows_60s"] = g["dst_port"].count().to_numpy()
    df["bytes_60s"] = g["bytes_sent"].sum().to_numpy()
    df["port_chg"] = (
        df.groupby("src_ip")["dst_port"]
        .transform(lambda s: s.ne(s.shift()))
        .astype(int)
    )
    return df


# --- Diapo 41 : Entropie de Shannon : DGA & Tunneling DNS ---
def shannon_entropy(text) -> float:
    if not text or pd.isna(text):
        return 0.0
    s = str(text)
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in Counter(s).values())


# --- Diapos 41-42 : Variables lexicales & Incohérences protocole ---
def add_dns_lexical_features(df: pd.DataFrame) -> pd.DataFrame:
    df = df.copy()
    df["qname_entropy"] = df["qname"].map(shannon_entropy)

    q = df["qname"].astype("string").fillna("")
    df["qname_len"] = q.str.len().astype(int)
    df["digit_ratio"] = (q.str.count(r"\d") / q.str.len().clip(lower=1)).astype(float)
    df["sub_depth"] = q.str.count(r"\.").astype(int)

    # Détecter un protocole chiffré ou admin sur port non standard (évasion pare-feu)
    df["non_std_tls"] = (
        (df["service"] == "TLS") & ~df["dst_port"].isin([443, 8443])
    ).astype(int)
    return df


# --- Diapo 43 : Encodage cyclique du temps (sin / cos) ---
def add_cyclical_time(df: pd.DataFrame) -> pd.DataFrame:
    df = df.copy()
    ts = df["timestamp"]
    h = ts.dt.hour + ts.dt.minute / 60.0

    # Projection sur le cercle unité (24h)
    angle = 2 * np.pi * h / 24.0
    df["hour_sin"] = np.sin(angle)
    df["hour_cos"] = np.cos(angle)

    # Indicateur métier : hors heures ouvrées
    df["is_off_hours"] = ((h < 7) | (h >= 20)).astype(int)
    return df


if __name__ == "__main__":
    raw_df = pd.read_parquet(BASE_DIR / "flows_clean.parquet")
    enriched = (
        raw_df
        .pipe(add_flow_ratios)
        .pipe(add_rolling_fanout)
        .pipe(add_dns_lexical_features)
        .pipe(add_cyclical_time)
    )
    new_cols = [c for c in enriched.columns if c not in raw_df.columns]
    print(f"Variables créées ({len(new_cols)}) : {new_cols}")
    print("\nAperçu des variables DNS / DGA suspectes :")
    print(enriched[enriched["qname_entropy"] > 3.5][["qname", "qname_entropy", "qname_len", "sub_depth", "label"]].drop_duplicates().head(10))
