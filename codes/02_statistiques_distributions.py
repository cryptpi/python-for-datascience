"""Section 2 : Statistiques descriptives & Distributions asymétriques (Diapos 9 à 11)."""

from pathlib import Path
import numpy as np
import pandas as pd

BASE_DIR = Path(__file__).resolve().parent
df = pd.read_parquet(BASE_DIR / "flows_clean.parquet")

# --- Diapo 9 : Au-delà de la moyenne : Quantiles & p99 ---
cols = ["bytes_sent", "duration_ms", "flow_rate"]
qs = [0.50, 0.90, 0.95, 0.99, 0.999]

# Profil de queues lourdes en un seul appel
tail_stats = df[cols].quantile(qs).T

# Ajouter l'écart interquartile (IQR = Q3 - Q1)
q75 = df[cols].quantile(0.75)
q25 = df[cols].quantile(0.25)
tail_stats["IQR"] = q75 - q25

print("=== Quantiles & IQR (queues lourdes) ===")
print(tail_stats.round(1))

# --- Diapo 10 : Asymétrie, Aplatissement & Courbe ECDF ---
print("\n=== Asymétrie (skew) et Aplatissement (kurtosis) ===")
# Asymétrie (> 2 => queue lourde) et kurtosis
for c in ["bytes_sent", "duration_ms"]:
    sk = df[c].skew()
    kt = df[c].kurt()
    print(f"{c:12s} skew={sk:6.1f} kurt={kt:7.1f}")


# Calcul direct d'une ECDF sans aucun binning
def ecdf(series: pd.Series):
    x = np.sort(series.dropna().to_numpy())
    y = np.arange(1, len(x) + 1) / len(x)
    return x, y


x_bytes, y_bytes = ecdf(df["bytes_sent"])
p50_val = x_bytes[np.searchsorted(y_bytes, 0.50)]
p99_val = x_bytes[np.searchsorted(y_bytes, 0.99)]
print(f"\nECDF bytes_sent -> p50={p50_val:.0f} o, p99={p99_val:.0f} o")

# --- Diapo 11 : Variables catégorielles & Longue traîne ---
# Part cumulée des 10 ports les plus fréquents
port_share = df["dst_port"].value_counts(normalize=True)
top10 = pd.DataFrame({
    "part_%": (port_share * 100).round(2),
    "cumul_%": (port_share.cumsum() * 100).round(1),
}).head(10)
print("\n=== Top-10 ports de destination ===")
print(top10)

# Isoler la longue traîne (ports < 0,1 % du trafic)
rare_ports = port_share[port_share < 0.001].index
rare_flows = df[df["dst_port"].isin(rare_ports)]
print(f"\nPorts rares (< 0,1 %) : {len(rare_ports)} ports distincts, {len(rare_flows)} flux")
