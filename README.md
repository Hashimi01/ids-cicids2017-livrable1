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

## Plan du rapport

1. Données et audit préliminaire : choix du jeu, intégrité, prévention des fuites
2. Prétraitement : mise à l'échelle, partitionnement par blocs de 5 minutes, déséquilibre des classes
3. Sélection de variables par information mutuelle (64 variables réduites à 20)
4. Architectures : LSTM et XGBoost
5. Reproductibilité
- Annexe A : dictionnaire des 85 colonnes

## Données

Les données ne sont pas incluses. Elles proviennent du dossier `traffic_labels` de [bvsam/cic-ids-2017](https://huggingface.co/datasets/bvsam/cic-ids-2017) (Hugging Face). Pour vérifier les fichiers téléchargés : `sha256sum -c SHA256SUMS`.
