# IDS par apprentissage automatique – Livrable 1

**Méthodologie et conception technique** d'un système de détection d'intrusions (IDS) sur CIC-IDS2017, comparant un LSTM et XGBoost.

Projet de fin de semestre, module IA et Cybersécurité
Université de Nouakchott, Faculté des Sciences et Techniques, Département Informatique
Année universitaire 2026-2027

**Étudiant :** Abdellahi Mohamed EL Hachmy (C-21454). Projet réalisé en groupe.

## Contenu

| Fichier | Description |
|---|---|
| [`Livrable1_Methodologie.pdf`](Livrable1_Methodologie.pdf) | Rapport, version à lire |
| [`Livrable1_Methodologie.docx`](Livrable1_Methodologie.docx) | Rapport, version Word |
| [`SHA256SUMS`](SHA256SUMS) | Empreintes des 8 fichiers de données utilisés |
| [`src/prepare.py`](src/prepare.py) | Nettoyage, anti-fuite, mise à l'échelle, séquences |
| [`src/blocksplit.py`](src/blocksplit.py) | Partition train / validation / test par blocs de 5 minutes |
| [`src/train.py`](src/train.py) | Information mutuelle, choix de k, XGBoost, LSTM, expériences de contrôle |
| [`run_all.sh`](run_all.sh), [`requirements.txt`](requirements.txt) | Lancement et versions figées |

## Plan du rapport

1. Données et audit préliminaire : choix du jeu, intégrité, prévention des fuites
2. Prétraitement : mise à l'échelle, partitionnement par blocs de 5 minutes, déséquilibre des classes
3. Sélection de variables par information mutuelle (64 variables réduites à 20)
4. Architectures : LSTM et XGBoost
5. Reproductibilité
- Annexe A : dictionnaire des 85 colonnes

## Reproduire

Les données ne sont pas incluses. Elles proviennent du dossier `traffic_labels` de [bvsam/cic-ids-2017](https://huggingface.co/datasets/bvsam/cic-ids-2017) (Hugging Face).

1. Créer l'environnement (Python 3.13) : `uv venv --python 3.13 .venv`, puis `uv pip install --python .venv/Scripts/python.exe -r requirements.txt` (sous Linux ou macOS : `.venv/bin/python`).
2. Placer les 8 fichiers Parquet dans `data/raw/`, puis les vérifier depuis ce dossier : `sha256sum -c ../../SHA256SUMS`.
3. Lancer `bash run_all.sh`. Prévoir plusieurs heures sur un PC portable sans GPU.

Les sorties sont écrites dans `data/proc/`, `models/` et `results/`. Ce dépôt couvre la préparation et l'entraînement ; l'évaluation sur le test et la génération des rapports n'y figurent pas.
