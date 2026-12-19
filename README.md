# Détection d'intrusions réseau par apprentissage automatique

### Livrable 1 : méthodologie et conception technique

![Python 3.13](https://img.shields.io/badge/Python-3.13-3776AB?logo=python&logoColor=white)
![PyTorch 2.9.1](https://img.shields.io/badge/PyTorch-2.9.1-EE4C2C?logo=pytorch&logoColor=white)
![XGBoost 3.1.2](https://img.shields.io/badge/XGBoost-3.1.2-1F4E79)
![Données CIC-IDS2017](https://img.shields.io/badge/Données-CIC--IDS2017-555555)

Conception d'un système de détection d'intrusions (IDS) supervisé sur CIC-IDS2017. Deux modèles complémentaires sont définis : un **LSTM**, qui lit les 10 derniers flux d'un même hôte, et **XGBoost**, qui classe chaque flux isolément.

**[Lire le rapport (PDF)](Livrable1_Methodologie.pdf)** · [Version Word](Livrable1_Methodologie.docx)

| | |
|---|---|
| **Étudiant** | Abdellahi Mohamed EL Hachmy (C-21454), projet réalisé en groupe |
| **Établissement** | Université de Nouakchott, Faculté des Sciences et Techniques, Département Informatique |
| **Module** | IA et Cybersécurité, projet de fin de semestre |
| **Année universitaire** | 2026-2027 |

## Sommaire

- [En bref](#en-bref)
- [Chaîne de traitement](#chaîne-de-traitement)
- [Choix méthodologiques](#choix-méthodologiques)
- [Architectures](#architectures)
- [Structure du dépôt](#structure-du-dépôt)
- [Reproduire](#reproduire)
- [Périmètre](#périmètre)
- [Référence](#référence)

## En bref

| Élément | Valeur |
|---|---|
| Flux après nettoyage | 2 830 425 |
| Classes | 8 (trafic bénin et 7 familles d'attaques) |
| Trafic bénin | 80,3 % |
| Colonnes d'origine | 85, toutes décrites dans l'annexe A du rapport |
| Variables | 64 après nettoyage, 20 après sélection |
| Partition | 496 blocs de 5 minutes : 324 train, 80 validation, 92 test |

![Distribution des classes dans les trois parties](figures/classes.png)

## Chaîne de traitement

```mermaid
flowchart LR
    A[Fichiers bruts] --> B[Audit et nettoyage]
    B --> C[Retrait des attributs<br/>à risque de fuite]
    C --> D[Partition par blocs<br/>de 5 minutes]
    D --> E[Mise à l'échelle<br/>ajustée sur le train]
    E --> F[Sélection par<br/>information mutuelle]
    F --> G[XGBoost<br/>flux isolé]
    F --> H[LSTM<br/>10 flux par hôte]
```

## Choix méthodologiques

| Problème | Solution retenue |
|---|---|
| Fuite d'information | Adresses IP, ports, horodatage et Flow ID ne sont jamais fournis aux modèles |
| Flux voisins répartis entre train et test | Des blocs de temps entiers sont affectés à une seule partie |
| Valeurs très dispersées | Transformation logarithmique signée, centrage-réduction, bornage à ±10 |
| Déséquilibre des classes | Sous-échantillonnage des classes majoritaires et pénalisation par coût, sur le train |
| Dimension | Information mutuelle, puis retrait des variables redondantes (Spearman > 0,95) |

![Information mutuelle des 30 premières variables non redondantes](figures/mi.png)

## Architectures

| | LSTM | XGBoost |
|---|---|---|
| **Entrée** | Tenseur (échantillons, 10, variables + masque) | Un flux |
| **Structure** | 2 couches de 64 unités, dropout 0,3 | 600 itérations au plus, profondeur 8 |
| **Taux d'apprentissage** | 0,001 (Adam) | 0,1 |
| **Fonction de perte** | Entropie croisée pondérée | `multi:softprob`, exemples pondérés |
| **Arrêt anticipé** | 3 époques sans gain de F1 macro | 25 itérations sans gain de perte logarithmique |

![F1 macro de validation au fil des époques](figures/apprentissage.png)

*Scores de validation uniquement, utilisés pour régler les modèles.*

## Structure du dépôt

```text
.
├── Livrable1_Methodologie.pdf    Rapport
├── Livrable1_Methodologie.docx   Rapport, version Word
├── figures/                      Figures du rapport
├── src/
│   ├── inspect_raw.py            Exploration des fichiers bruts
│   ├── audit_raw.py              Audit : doublons, valeurs invalides, ordre des flux
│   ├── dictionnaire.py           Dictionnaire des 85 colonnes
│   ├── prepare.py                Nettoyage, anti-fuite, mise à l'échelle, séquences
│   ├── blocksplit.py             Partition par blocs de temps
│   └── train.py                  Sélection de variables, XGBoost et LSTM
├── run_all.sh                    Exécution de toutes les étapes
├── requirements.txt              Versions figées
└── SHA256SUMS                    Empreintes des fichiers de données
```

## Reproduire

**Prérequis :** Python 3.13, [uv](https://docs.astral.sh/uv/), Bash (Git Bash sous Windows). Configuration utilisée : PC portable, 16 Go de mémoire, sans GPU.

**1. Installer l'environnement**

```bash
git clone https://github.com/Hashimi01/ids-cicids2017-livrable1.git
cd ids-cicids2017-livrable1
uv venv --python 3.13 .venv
uv pip install --python .venv/Scripts/python.exe -r requirements.txt   # Linux, macOS : .venv/bin/python
```

**2. Placer les données**

Les données ne sont pas incluses. Télécharger les 8 fichiers Parquet du dossier `traffic_labels` de [bvsam/cic-ids-2017](https://huggingface.co/datasets/bvsam/cic-ids-2017) dans `data/raw/`, puis les vérifier :

```bash
(cd data/raw && sha256sum -c ../../SHA256SUMS)
```

**3. Lancer la chaîne**

```bash
bash run_all.sh
```

Prévoir environ une heure sans GPU. Les sorties sont écrites dans `data/proc/`, `models/` et `results/`. La graine aléatoire est fixée à 42.

## Périmètre

Ce dépôt se limite au livrable 1 : des données brutes à la définition des architectures. L'évaluation sur le test, les expériences de contrôle annoncées en section 4.3 du rapport et la génération des documents relèvent du livrable 2 et n'y figurent pas.

## Référence

I. Sharafaldin, A. H. Lashkari, A. A. Ghorbani, « Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization », ICISSP 2018. [Page du jeu de données](https://www.unb.ca/cic/datasets/ids-2017.html)
