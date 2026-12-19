"""Etape 1 - nettoyage, anti-fuite, partition par blocs temporels, mise a l'echelle, sequences.
Sortie : data/proc/*.npy + results/prepare.json"""
import glob, json, os, sys
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import numpy as np, pandas as pd
from sklearn.model_selection import train_test_split
from blocksplit import block_split

SEED, BLOCK = 42, '5min'
CLASSES = ['BENIGN', 'DoS', 'DDoS', 'PortScan', 'BruteForce', 'WebAttack', 'Bot', 'Infiltration']
IDS = ['Flow ID', 'Source IP', 'Source Port', 'Destination IP', 'Destination Port', 'Timestamp']

def family(l):
    if l == 'BENIGN': return 'BENIGN'
    if l.startswith('DoS') or l == 'Heartbleed': return 'DoS'
    if l.startswith('Web'): return 'WebAttack'
    if l.endswith('Patator'): return 'BruteForce'
    return l

os.makedirs('data/proc', exist_ok=True)
rep, X, meta = {'files': {}}, [], []
for f in sorted(glob.glob('data/raw/*.parquet')):
    d = pd.read_parquet(f); d.columns = [c.strip() for c in d.columns]
    r = {'lignes_brutes': len(d)}
    d = d.dropna(subset=['Label', 'Timestamp']); r['vides'] = r['lignes_brutes'] - len(d)
    n = len(d); d = d.drop_duplicates(); r['doublons'] = n - len(d)
    n = len(d); d = d[d['Flow Duration'] >= 0]; r['duree_negative'] = n - len(d); r['final'] = len(d)
    lab = d.Label.str.replace('\x96', '-', regex=False)
    internal_d = d['Destination IP'].str.startswith('192.168.10.'); internal_s = d['Source IP'].str.startswith('192.168.10.')
    host = d['Destination IP'].where(internal_d, d['Source IP'].where(internal_s, 'autre'))  # hote protege ; sert UNIQUEMENT a grouper
    meta.append(pd.DataFrame({'label': lab.values, 'minute': d.Timestamp.dt.floor('min').values,
                              'block': d.Timestamp.dt.floor(BLOCK).values, 'host': host.values}))
    x = d.drop(columns=IDS + ['Label', 'Fwd Header Length.1'])
    proto = x.pop('Protocol')
    x['Proto_TCP'], x['Proto_UDP'] = (proto == 6).astype('f4'), (proto == 17).astype('f4')
    x = x.astype('f4'); x = x.mask(~np.isfinite(x))
    sentinel = ['Init_Win_bytes_forward', 'Init_Win_bytes_backward']      # -1 = pas de fenetre TCP : valeur porteuse de sens
    rest = [c for c in x if c not in sentinel]; x[rest] = x[rest].mask(x[rest] < 0)
    r['valeurs_invalides'] = int(x.isna().sum().sum()); r['lignes_invalides'] = int(x.isna().any(axis=1).sum())
    rep['files'][os.path.basename(f).split('.pcap')[0]] = r
    names = list(x.columns); X.append(x.to_numpy('f4')); del d, x
X = np.concatenate(X); meta = pd.concat(meta, ignore_index=True)
y = meta.label.map(family).map({c: i for i, c in enumerate(CLASSES)}).to_numpy('i8')
g = meta.block.astype('int64').to_numpy(); g = np.unique(g, return_inverse=True)[1]
print(X.shape, np.bincount(y), 'blocs', g.max() + 1, flush=True)

# --- partition : blocs de 5 min entiers, stratifiee par sous-type (voir blocksplit.py)
sub = meta.label.to_numpy(); codes, scode = np.unique(sub, return_inverse=True); NG, NL = g.max() + 1, len(codes)
assign, crit = block_split(np.bincount(g * NL + scode, minlength=NG * NL).reshape(NG, NL), SEED)
allidx = np.arange(len(y)); tr, va, te = (np.flatnonzero(assign[g] == k) for k in range(3))
split = np.zeros(len(y), 'i1'); split[va] = 1; split[te] = 2      # 0 train, 1 validation, 2 test
assert not (set(g[tr]) & set(g[te])) and not (set(g[va]) & set(g[te])) and not (set(g[tr]) & set(g[va]))
rep['split'] = {'graine': SEED, 'critere': crit,
    'familles': {c: [int(((y == i) & (split == k)).sum()) for k in range(3)] for i, c in enumerate(CLASSES)},
    'sous_types': {l: [int(((sub == l) & (split == k)).sum()) for k in range(3)] for l in sorted(set(sub))},
    'blocs': [int(len(np.unique(g[split == k]))) for k in range(3)]}
print(json.dumps(rep['split'], indent=1), flush=True)

# --- variables constantes / strictement dupliquees (constatees sur le train)
T = X[split == 0]
const = [c for j, c in enumerate(names) if np.nanmin(T[:, j]) == np.nanmax(T[:, j])]
keep = [j for j, c in enumerate(names) if c not in const]; dup, uniq, seen = {}, [], {}
for j in keep:
    h = hash(np.nan_to_num(T[:, j], nan=-9).tobytes())
    if h in seen: dup[names[j]] = names[seen[h]]
    else: seen[h] = j; uniq.append(j)
rep['constantes'], rep['dupliquees'] = const, dup
raw = X[:, uniq]; names = [names[j] for j in uniq]; del X, T
rep['variables'] = names

def scale(raw, fit):
    """mediane -> log signe -> centrage-reduction ; tout est ajuste sur `fit` seulement."""
    med = np.nanmedian(raw[fit], axis=0); out = np.empty_like(raw)
    for j in range(raw.shape[1]):
        c = np.where(np.isnan(raw[:, j]), med[j], raw[:, j]); c = np.sign(c) * np.log1p(np.abs(c))
        m, s = c[fit].mean(dtype='f8'), c[fit].std(dtype='f8'); out[:, j] = np.clip((c - m) / (s or 1), -10, 10)
    return out
Z = scale(raw, split == 0); np.save('data/proc/X.npy', Z)

# --- jumeaux : vecteurs de test identiques a un vecteur du train
h = pd.util.hash_pandas_object(pd.DataFrame(np.nan_to_num(raw, nan=-9)), index=False).to_numpy()
def twins(trm, tem): m = np.isin(h[tem], h[trm]); return {c: float(m[y[tem] == i].mean()) for i, c in enumerate(CLASSES)} | {'total': float(m.mean())}
rep['jumeaux_blocs'] = twins(split != 2, split == 2)
# --- partition aleatoire stratifiee (temoin, pour mesurer l'optimisme)
rtr, rte = train_test_split(allidx, test_size=.2, stratify=y, random_state=SEED); rtr, rva = train_test_split(rtr, test_size=.2, stratify=y[rtr], random_state=SEED)
rs = np.zeros(len(y), 'i1'); rs[rva] = 1; rs[rte] = 2
rep['jumeaux_aleatoire'] = twins(rs != 2, rs == 2)
np.save('data/proc/X_rand.npy', scale(raw, rs == 0))

# --- sequences : flux du meme hote protege, dans le meme bloc, ordre par minute
host = meta.host.astype('category').cat.codes.to_numpy(); minute = meta.minute.astype('int64').to_numpy()
def order(tie):
    o = np.lexsort((tie, minute, g, host)); key = host[o].astype('i8') * (g.max() + 1) + g[o]
    st = np.r_[True, key[1:] != key[:-1]]; start = np.maximum.accumulate(np.where(st, np.arange(len(o)), 0))
    rank = np.empty(len(o), 'i8'); rank[o] = np.arange(len(o)); return o, rank, start
for nm, tie in (('shuf', np.random.default_rng(SEED).permutation(len(y))), ('file', allidx)):
    o, rank, start = order(tie); np.savez('data/proc/seq_%s.npz' % nm, o=o, rank=rank, start=start)
np.savez('data/proc/meta.npz', y=y, g=g, split=split, rsplit=rs, sub=scode.astype('i1'), subnames=codes.astype('U40'), names=np.array(names))
json.dump(rep, open('results/prepare.json', 'w', encoding='utf8'), indent=1, ensure_ascii=False)
print({k: rep[k] for k in ('constantes', 'dupliquees', 'jumeaux_blocs', 'jumeaux_aleatoire')}, len(names))
