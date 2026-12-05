"""Section 5 : Analyse temporelle & Chasse aux menaces (Threat Hunting) (Diapos 26 à 30)."""

from pathlib import Path
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import seaborn as sns
import pandas as pd

BASE_DIR = Path(__file__).resolve().parent
OUT_DIR = BASE_DIR / "outputs"
OUT_DIR.mkdir(exist_ok=True)

df = pd.read_parquet(BASE_DIR / "flows_clean.parquet")

# --- Diapo 26 : Rééchantillonnage temporel (.resample()) ---
# 1. Trier chronologiquement et indexer sur UTC
ts_df = df.sort_values("timestamp").set_index("timestamp")

# 2. Agréger par pas régulier d'une minute
per_min = ts_df.resample("1min").agg(
    flows=("src_ip", "size"),
    bytes_sum=("bytes_sent", "sum"),
    uniq_ips=("src_ip", "nunique"),
).fillna(0)

# --- Diapo 27 : Fenêtres glissantes & Détection de rafales ---
# Ligne de base adaptative (médiane & MAD 60 min)
w = per_min["flows"].rolling("60min")
roll_med = w.median()
roll_mad = (per_min["flows"] - roll_med).abs()
roll_mad = roll_mad.rolling("60min").median()

# Score de rafale robuste aux pics antérieurs
per_min["burst_z"] = 0.6745 * (per_min["flows"] - roll_med) / (roll_mad + 1.0)
alerts = per_min[per_min["burst_z"] > 6.0]
print(f"=== Détection de rafales (burst_z > 6.0) : {len(alerts)} minutes en alerte ===")
print(alerts.nlargest(5, "burst_z")[["flows", "bytes_sum", "uniq_ips", "burst_z"]])

# --- Diapo 28 : Temps inter-arrivées & Beaconing C2 ---
# Trier par couple (source, cible) puis temps
df = df.sort_values(["src_ip", "dst_ip", "timestamp"])

# Temps inter-arrivées (IAT) en secondes
df["iat_s"] = (
    df.groupby(["src_ip", "dst_ip"])["timestamp"]
    .diff()
    .dt.total_seconds()
)

# Coefficient de variation : CV = std / mean
beacon = df.groupby(["src_ip", "dst_ip"])["iat_s"]
stats = beacon.agg(["count", "mean", "std"])
stats["cv"] = stats["std"] / stats["mean"]
suspects = stats.query("count >= 20 and cv < 0.15")
print("\n=== Détection de Beaconing C2 (count >= 20 et CV < 0.15) ===")
print(suspects)

# --- Diapo 29 : Heatmaps d'activité (Jour x Heure UTC) ---
ssh = df[df["dst_port"] == 22].copy()
ssh["dow"] = ssh["timestamp"].dt.day_of_week
ssh["hour"] = ssh["timestamp"].dt.hour

# Matrice 7 jours x 24 heures
piv = ssh.pivot_table(
    index="dow",
    columns="hour",
    values="src_ip",
    aggfunc="size",
    fill_value=0,
)

fig, ax = plt.subplots(figsize=(9, 4), dpi=150)
sns.heatmap(piv, cmap="YlOrRd", ax=ax)
ax.set_title("Activité SSH (port 22) — Jour x Heure UTC")
ax.set_xlabel("Heure UTC")
ax.set_ylabel("Jour de la semaine (0=Lun .. 6=Dim)")
heatmap_path = OUT_DIR / "eda_ssh_heatmap.png"
fig.savefig(heatmap_path, bbox_inches="tight")
plt.close(fig)
print(f"\nHeatmap SSH enregistrée dans {heatmap_path}")

# --- Diapo 30 : Reconstruction de sessions (Sessionization) ---
df = df.sort_values(["src_ip", "timestamp"])

# Nouvelle session dès qu'un silence > 60 s survient
gap = df.groupby("src_ip")["timestamp"].diff() > pd.Timedelta("60s")

# Numéro de session incrémental par adresse IP
df["session_id"] = gap.groupby(df["src_ip"]).cumsum()

# Résumer chaque campagne (durée & ports scannés)
sess = df.groupby(["src_ip", "session_id"]).agg(
    n_flows=("dst_port", "size"),
    n_ports=("dst_port", "nunique"),
)
print("\n=== Top-5 sessions les plus agressives (ports distincts) ===")
print(sess.nlargest(5, "n_ports"))
