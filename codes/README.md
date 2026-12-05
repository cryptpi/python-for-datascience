# Scripts — Chapitre 03 : Analyse Exploratoire & Ingénierie de Variables en Cybersécurité

Ce dossier regroupe l'ensemble des scripts Python présentés dans le support de cours
`03_Analyse_Exploratoire_Cybersecurite.pdf`, organisés section par section.

## Prérequis

```bash
pip install -r requirements.txt
```

## Ordre d'exécution recommandé

| Script | Section du cours | Diapositives |
| --- | --- | --- |
| `00_generer_donnees.py` | Génération du jeu synthétique `flows_clean.parquet` (sortie du Chapitre 02) | — |
| `01_enjeux_eda.py` | 1. Enjeux de l'EDA : déséquilibre des classes & taux de base | p. 6 |
| `02_statistiques_distributions.py` | 2. Statistiques & distributions asymétriques (quantiles, skew/kurt, ECDF, longue traîne) | p. 9–11 |
| `03_agregations_profilage.py` | 3. Agrégations & profilage comportemental (`groupby`, Top-N, `crosstab`, `/24`) | p. 14–17 |
| `04_visualisation_securite.py` | 4. Visualisation sécurité (`ecdfplot`, `histplot` log, `boxenplot`) | p. 20–22 |
| `05_analyse_temporelle.py` | 5. Analyse temporelle & Threat Hunting (`resample`, rafales MAD, IAT/Beaconing, heatmap SSH, sessions) | p. 26–30 |
| `06_correlations_multivariee.py` | 6. Corrélations & analyse multivariée (Pearson vs Spearman, heatmap, nuage 2D, paradoxe de Simpson) | p. 32–35 |
| `07_ingenierie_variables.py` | 7. Ingénierie de variables (ratios, fan-out 60s, entropie Shannon, lexical, sin/cos) | p. 39–43 |
| `08_selection_pipeline_ml.py` | 8. Pipeline d'enrichissement, validation & sélection sans fuite (Spearman + MI sur train) | p. 45–46 |

## Utilisation rapide

```bash
python3 00_generer_donnees.py
python3 01_enjeux_eda.py
python3 02_statistiques_distributions.py
python3 03_agregations_profilage.py
python3 04_visualisation_securite.py
python3 05_analyse_temporelle.py
python3 06_correlations_multivariee.py
python3 07_ingenierie_variables.py
python3 08_selection_pipeline_ml.py
```

Les graphiques générés sont enregistrés dans le sous-dossier `outputs/`, et le jeu enrichi final
est exporté vers `flows_features.parquet`.
