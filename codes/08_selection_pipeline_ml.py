"""Section 8 : Sélection de variables, Anti-fuite & Pipeline d'export ML (Diapos 45 à 46)."""

import importlib
from pathlib import Path
import sys
import numpy as np
import pandas as pd
from sklearn.feature_selection import mutual_info_classif
from sklearn.model_selection import train_test_split

BASE_DIR = Path(__file__).resolve().parent
if str(BASE_DIR) not in sys.path:
    sys.path.insert(0, str(BASE_DIR))

fe = importlib.import_module("07_ingenierie_variables")

# --- Diapo 46 : Pipeline d'enrichissement & assert_features() ---
feat_df = (
    pd.read_parquet(BASE_DIR / "flows_clean.parquet")
    .pipe(fe.add_flow_ratios)
    .pipe(fe.add_rolling_fanout)
    .pipe(fe.add_dns_lexical_features)
    .pipe(fe.add_cyclical_time)
)

num = feat_df.select_dtypes("number").to_numpy(dtype=float)
assert not np.isnan(num).any() and not np.isinf(num).any(), "NaN/inf détectés !"

out_parquet = BASE_DIR / "flows_features.parquet"
feat_df.to_parquet(out_parquet, index=False)
print(f"Matrice exportée : {out_parquet} ({feat_df.shape[0]} lignes, {feat_df.shape[1]} colonnes)")

# --- Diapo 45 : Élaguer la redondance & Information Mutuelle ---
# Exclure identifiants bruts (src_ip, dst_ip, timestamp, qname) et colonnes non numériques
feature_cols = [
    c for c in feat_df.select_dtypes("number").columns
    if c not in {"dst_port"}  # dst_port est nominal, pas ordinal linéaire
]
X = feat_df[feature_cols]
y = (feat_df["label"] != "Benign").astype(int)

# 1. TOUJOURS découper train / test EN PREMIER !
X_train, X_test, y_train, y_test = train_test_split(
    X, y, test_size=0.2, stratify=y, random_state=42
)

# 2. Filtrer |Spearman| > 0.95 sur X_train seul
corr = X_train.corr(method="spearman").abs()
upper = corr.where(np.triu(np.ones(corr.shape), k=1).astype(bool))
drop_cols = [c for c in upper if (upper[c] > 0.95).any()]
X_tr = X_train.drop(columns=drop_cols)
print(f"\nColonnes redondantes supprimées (|Spearman| > 0.95 sur train) : {drop_cols}")

# 3. Classer par Information Mutuelle (non linéaire)
mi = pd.Series(
    mutual_info_classif(X_tr, y_train, random_state=42),
    index=X_tr.columns,
).sort_values(ascending=False)

print("\n=== Classement des variables par Information Mutuelle (sur X_train) ===")
print(mi.round(4))
