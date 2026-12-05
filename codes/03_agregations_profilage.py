"""Section 3 : Agrégations, GroupBy & Profilage comportemental (Diapos 14 à 17)."""

from pathlib import Path
import pandas as pd

BASE_DIR = Path(__file__).resolve().parent
df = pd.read_parquet(BASE_DIR / "flows_clean.parquet")

# --- Diapo 14 : Profilage par hôte avec groupby().agg() ---
# Agrégations nommées propres par IP source
host_stats = df.groupby("src_ip").agg(
    n_flows=("dst_port", "size"),
    n_ports=("dst_port", "nunique"),
    n_targets=("dst_ip", "nunique"),
    sum_bytes=("bytes_sent", "sum"),
    med_bytes=("bytes_sent", "median"),
    p95_dur=("duration_ms", lambda s: s.quantile(0.95)),
).reset_index()

# --- Diapo 15 : Top-N émetteurs, Cibles & Ports critiques ---
# Part du volume total générée par chaque hôte
total_b = host_stats["sum_bytes"].sum()
host_stats["share_%"] = (100 * host_stats["sum_bytes"] / total_b).round(2)

# Top-5 scanners (nombre de ports distincts)
top_scanners = host_stats.nlargest(5, "n_ports")
print("=== Top-5 scanners (ports distincts) ===")
print(top_scanners[["src_ip", "n_ports", "n_targets", "n_flows"]])

# Top-5 exfiltrateurs potentiels (volume émis)
top_talkers = host_stats.nlargest(5, "sum_bytes")
print("\n=== Top-5 talkers (volume émis) ===")
print(top_talkers[["src_ip", "sum_bytes", "share_%", "n_targets"]])

# --- Diapo 16 : Tables de contingence & pivot_table ---
# Proportions par ligne (normalize="index")
ct = pd.crosstab(
    df["protocol"],
    df["label"],
    normalize="index",
).round(3)
print("\n=== Table de contingence protocole x label (proportions par ligne) ===")
print(ct)

# Médiane des octets par (protocole x classe)
piv = df.pivot_table(
    index="protocol",
    columns="label",
    values="bytes_sent",
    aggfunc="median",
    observed=False,
)
print("\n=== Médiane de bytes_sent par (protocole x label) ===")
print(piv.round(1))

# --- Diapo 17 : Comparer un hôte à son sous-réseau (/24) ---
# Extraire le préfixe /24 de chaque IP source
df["subnet_24"] = df["src_ip"].str.rsplit(".", n=1).str[0] + ".0/24"

# Médiane des pairs alignée sur chaque ligne !
grp = df.groupby(["subnet_24", "protocol"], observed=False)
peer_med = grp["bytes_sent"].transform("median")

# Ratio d'écart par rapport au VLAN pair
df["peer_ratio"] = df["bytes_sent"] / (peer_med + 1)
suspects = df[df["peer_ratio"] > 50]
print(f"\n=== Flux suspects par rapport à leur sous-réseau /24 (peer_ratio > 50) : {len(suspects)} ===")
print(suspects[["src_ip", "subnet_24", "bytes_sent", "peer_ratio", "label"]].head(10))
