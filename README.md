# Analyse Exploratoire & Ingénierie de Variables en Cybersécurité

Dépôt de cours et de travaux pratiques — **Université Ibn Tofaïl (Kénitra)** · Master IST  
Enseignant : **Moussa Moussaoui** (`moussa.moussaoui@uit.ac.ma`)

## Contenu du dépôt

```text
.
├── cours/
│   └── 03_Analyse_Exploratoire_Cybersecurite.pdf   # Support de cours complet
├── codes/
│   ├── 00_generer_donnees.py                       # Générateur du jeu synthétique flows_clean.parquet
│   ├── 01_enjeux_eda.py                            # Déséquilibre des classes & paradoxe de précision
│   ├── 02_statistiques_distributions.py            # Quantiles, IQR, skewness, ECDF & ports rares
│   ├── 03_agregations_profilage.py                 # GroupBy, Top-N, crosstab, comparaison /24
│   ├── 04_visualisation_securite.py                # ECDF, histogrammes log, boxenplot
│   ├── 05_analyse_temporelle.py                    # Resample, rafales MAD, IAT/Beaconing C2, heatmap SSH, sessions
│   ├── 06_correlations_multivariee.py              # Pearson vs Spearman, heatmap, nuages 2D, paradoxe de Simpson
│   ├── 07_ingenierie_variables.py                  # Ratios, fan-out 60s, entropie Shannon, lexical, sin/cos
│   ├── 08_selection_pipeline_ml.py                 # Pipeline .pipe(), assertions, sélection sans fuite (train only)
│   ├── flows_clean.parquet                         # Jeu propre d'entrée (13 colonnes, 30 000 flux)
│   ├── flows_features.parquet                      # Matrice enrichie exportée pour le ML (28 colonnes)
│   └── outputs/                                    # Graphiques générés par les scripts
├── tp/
│   ├── TP5_Analyse_Exploratoire_Cybersecurite.tex  # Énoncé du TP (LaTeX)
│   └── TP5_Analyse_Exploratoire_Cybersecurite.pdf  # Énoncé du TP compilé (PDF)
└── requirements.txt
```

## Installation rapide

```bash
python3 -m venv .venv
source .venv/bin/activate      # Sous Windows : .venv\Scripts\activate
pip install -r requirements.txt
```

## Exécution des scripts du cours

```bash
cd codes
python3 01_enjeux_eda.py
python3 02_statistiques_distributions.py
python3 03_agregations_profilage.py
python3 04_visualisation_securite.py
python3 05_analyse_temporelle.py
python3 06_correlations_multivariee.py
python3 07_ingenierie_variables.py
python3 08_selection_pipeline_ml.py
```

Pour régénérer `flows_clean.parquet` à tout moment :

```bash
python3 codes/00_generer_donnees.py
```

## Travaux Pratiques (TP 5)

Ouvrir [tp/TP5_Analyse_Exploratoire_Cybersecurite.pdf](tp/TP5_Analyse_Exploratoire_Cybersecurite.pdf) et travailler sur `codes/flows_clean.parquet` en suivant les exercices progressifs.

### Modalités de rendu (Évaluation)

Soumettre une **archive ZIP unique** nommée `Nom_Prenom_TP5.zip` contenant :

1. **`Nom_Prenom_TP5.pdf`** (rapport PDF de 3 à 5 pages) : réponses rédigées, tableaux de résultats, graphiques légendés et interprétations cybersécurité.
2. **`tp5_eda.py`** (ou notebook **`tp5_eda.ipynb`**) : code reproductible s'exécutant sur `flows_clean.parquet` et exportant `flows_features.parquet`.
3. **`outputs/`** : figures générées (`.png` ou `.pdf`). *(Ne pas inclure `.venv/` ni `flows_clean.parquet` dans l'archive.)*

Envoyer l'archive par e-mail avec l'objet `[Programmation Python - TP5] Nom Prénom`.

