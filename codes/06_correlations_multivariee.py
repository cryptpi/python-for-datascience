"""Section 6 : Corrélations, Relations multivariées & Paradoxe de Simpson (Diapos 32 à 35)."""

from pathlib import Path
import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import numpy as np
import pandas as pd
import seaborn as sns

BASE_DIR = Path(__file__).resolve().parent
OUT_DIR = BASE_DIR / "outputs"
OUT_DIR.mkdir(exist_ok=True)

df = pd.read_parquet(BASE_DIR / "flows_clean.parquet")

# --- Diapo 32 : Corrélation de Pearson vs. Spearman ---
num_cols = ["duration_ms", "bytes_sent", "bytes_recv", "flow_rate"]
corr_p = df[num_cols].corr(method="pearson")
corr_s = df[num_cols].corr(method="spearman")

# Repérer les paires où les outliers ou non-linéarités trompent Pearson
gap = (corr_s - corr_p).abs()
print("=== Corrélation de Spearman ===")
print(corr_s.round(2))
print("\nÉcart max |Spearman - Pearson| :", gap.max().max().round(2))

# --- Diapo 33 : Matrice de corrélation & Redondance ---
corr = df[num_cols].corr(method="spearman")

# Masquer le triangle supérieur (redondant)
mask = np.triu(np.ones_like(corr, dtype=bool))

fig, ax = plt.subplots(figsize=(7, 5.5), dpi=150)
sns.heatmap(
    corr,
    mask=mask,
    cmap="vlag",
    vmin=-1,
    vmax=1,
    center=0,
    annot=True,
    fmt=".2f",
    ax=ax,
)
ax.set_title("Matrice triangulaire des corrélations de Spearman")
corr_path = OUT_DIR / "eda_corr_spearman.png"
fig.savefig(corr_path, bbox_inches="tight")
plt.close(fig)

# --- Diapo 34 : Relations 2D : Nuages stratifiés & Hexbin ---
# 1. Garder toutes les attaques + échantillon Benign (filtré > 0 pour l'échelle log)
pos = df[(df["bytes_sent"] > 0) & (df["bytes_recv"] > 0)]
atk = pos[pos["label"] != "Benign"]
ben = pos[pos["label"] == "Benign"].sample(min(2000, (pos["label"] == "Benign").sum()), random_state=42)
sub = pd.concat([ben, atk])

# 2. Nuage log-log avec transparence
fig, ax = plt.subplots(figsize=(7.5, 4.5), dpi=150)
sns.scatterplot(
    data=sub,
    x="bytes_recv",
    y="bytes_sent",
    hue="label",
    alpha=0.55,
    s=22,
    ax=ax,
)
ax.set(xscale="log", yscale="log")
ax.set_title("Séparabilité 2D : bytes_recv vs bytes_sent (échelle log-log)")
scatter_path = OUT_DIR / "eda_scatter_2d.png"
fig.savefig(scatter_path, bbox_inches="tight")
plt.close(fig)

# Variante Hexbin pour gros volumes (> 100k points)
fig, ax = plt.subplots(figsize=(7.5, 4.5), dpi=150)
hb = ax.hexbin(pos["bytes_recv"], pos["bytes_sent"], gridsize=35, xscale="log", yscale="log", mincnt=1, cmap="viridis")
fig.colorbar(hb, ax=ax, label="Nombre de flux")
ax.set_xlabel("bytes_recv (log10)")
ax.set_ylabel("bytes_sent (log10)")
ax.set_title("Densité 2D Hexbin : bytes_recv vs bytes_sent")
hexbin_path = OUT_DIR / "eda_hexbin_2d.png"
fig.savefig(hexbin_path, bbox_inches="tight")
plt.close(fig)

print(f"\nGraphiques enregistrés : {corr_path.name}, {scatter_path.name}, {hexbin_path.name}")

# --- Diapo 35 : Le paradoxe de Simpson dans les logs réseau ---
df["is_attack"] = (df["label"] != "Benign").astype(int)

# 1. Corrélation globale (mélange TCP + UDP !)
g = df["duration_ms"].corr(df["is_attack"], method="spearman")

# 2. Corrélation stratifiée par protocole
by_proto = df.groupby("protocol", observed=False).apply(
    lambda d: d["duration_ms"].corr(d["is_attack"], method="spearman"),
    include_groups=False,
)
print("\n=== Paradoxe de Simpson : corrélation Spearman(duration_ms, is_attack) ===")
print(f"Globale (tous protocoles) : {g:.3f}")
print("Stratifiée par protocole :")
print(by_proto.round(3))
