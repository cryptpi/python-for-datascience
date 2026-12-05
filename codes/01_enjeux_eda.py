"""Section 1 : Enjeux de l'EDA — Déséquilibre des classes & Taux de base (Diapo 6)."""

from pathlib import Path
import pandas as pd

BASE_DIR = Path(__file__).resolve().parent

# Repartir du fichier propre exporté au Chapitre 02
df = pd.read_parquet(BASE_DIR / "flows_clean.parquet")

counts = df["label"].value_counts()
shares = df["label"].value_counts(normalize=True) * 100

summary = pd.DataFrame({
    "flux": counts,
    "part_%": shares.round(2),
})
print("=== Distribution réelle des classes ===")
print(summary)

naive_acc = shares.iloc[0]
print(f"\nParadoxe de précision : prédire toujours '{counts.index[0]}' donne {naive_acc:.2f}% de précision en ratant 100% des attaques !")
