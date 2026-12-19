"""Audit brut, fichier par fichier (memoire limitee)."""
import glob, numpy as np, pandas as pd
for f in sorted(glob.glob('data/raw/*.parquet')):
    d = pd.read_parquet(f); d.columns = [c.strip() for c in d.columns]
    n0 = len(d); d = d.dropna(subset=['Label', 'Timestamp']); n1 = len(d)
    dup = d.duplicated().sum()
    num = d.select_dtypes('number'); feat = num.drop(columns=['Source Port', 'Destination Port'])
    print('\n##', f.split('raw')[1][1:40], n0, n1, 'dup_full', dup, 'dup_feat', feat.duplicated().sum(),
          'inf', int(np.isinf(num.to_numpy(float)).any(1).sum()), 'nan', int(num.isna().any(axis=1).sum()),
          'neg_dur', int((d['Flow Duration'] < 0).sum()), 'mono', d.Timestamp.is_monotonic_increasing)
    neg = (feat < 0).sum(); print(' negatifs', neg[neg > 0].to_dict())
    print(' constantes', [c for c in feat if feat[c].nunique() <= 1])
    a = d[d.Label != 'BENIGN']
    for l, g in a.groupby('Label'):
        b = g.Timestamp.dt.floor('5min').value_counts()
        print('  ', ascii(l), len(g), g.Timestamp.min().time(), g.Timestamp.max().time(), 'blocs5', len(b), 'min1', g.Timestamp.dt.floor('min').nunique(),
              'src', g['Source IP'].value_counts().head(3).to_dict(), 'benins meme src', int(((d.Label == 'BENIGN') & d['Source IP'].isin(g['Source IP'].unique())).sum()))
    if len(a):  # ordre intra-minute : les attaques sont-elles regroupees ?
        m = d.Timestamp.dt.floor('min'); mm = m[d.Label != 'BENIGN'].value_counts().index[0]
        x = (d.Label[m == mm] != 'BENIGN').astype(int).to_numpy()
        print('   minute', mm, 'n', len(x), 'attaques', x.sum(), 'transitions', int(np.abs(np.diff(x)).sum()), 'attendu aleatoire', round(2*x.mean()*(1-x.mean())*len(x)))
    del d, num, feat
