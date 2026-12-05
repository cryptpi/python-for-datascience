"""Section 4 : Visualisation sécurité avec Matplotlib & Seaborn (Diapos 20 à 22)."""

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

sns.set_theme(style="whitegrid")

# --- Diapo 20 : API orientée objet (fig, ax) & ECDF ---
fig, ax = plt.subplots(figsize=(8, 4.5), dpi=150)
sns.ecdfplot(data=df[df["bytes_sent"] > 0], x="bytes_sent", hue="label", log_scale=True, ax=ax)
ax.set_title("Distribution des volumes émis")
ax.set_xlabel("Octets envoyés (échelle log10)")
ecdf_path = OUT_DIR / "eda_ecdf.pdf"
fig.savefig(ecdf_path, bbox_inches="tight")
plt.close(fig)

# --- Diapo 21 : Visualiser les queues lourdes (Échelle Log + common_norm=False) ---
fig, ax = plt.subplots(figsize=(7.5, 4.5), dpi=150)

# 1. Filtrer > 0 pour le log (ou utiliser log1p)
pos = df[df["bytes_sent"] > 0]

# 2. common_norm=False rend les classes rares
#    visibles face à 98,4 % de trafic Benign !
sns.histplot(
    data=pos,
    x="bytes_sent",
    hue="label",
    log_scale=True,
    element="step",
    stat="density",
    common_norm=False,
    ax=ax,
)
ax.set_title("Distributions comparées (échelle log10, common_norm=False)")
hist_path = OUT_DIR / "eda_histplot_log.png"
fig.savefig(hist_path, bbox_inches="tight")
plt.close(fig)

# --- Diapo 22 : Comparer les attaques : Boxenplot ---
fig, ax = plt.subplots(figsize=(7.5, 4.5), dpi=150)

order = ["Benign", "PortScan", "DDoS", "Exfiltration"]

# Boxenplot = conçu pour > 10 000 observations !
sns.boxenplot(
    data=pos,
    x="label",
    y="bytes_sent",
    order=order,
    ax=ax,
)
ax.set_yscale("log")
ax.set_title("Boxenplot log10(bytes_sent) par classe d'attaque")
boxen_path = OUT_DIR / "eda_boxenplot.png"
fig.savefig(boxen_path, bbox_inches="tight")
plt.close(fig)

print(f"Figures enregistrées dans {OUT_DIR} :")
print(f"  - {ecdf_path.name}")
print(f"  - {hist_path.name}")
print(f"  - {boxen_path.name}")
