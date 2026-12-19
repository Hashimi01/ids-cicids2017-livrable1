"""Etape 2 - selection (information mutuelle), XGBoost, LSTM, ablations.
Le test n'intervient dans AUCUN choix : k, arret anticipe et seuils viennent de la validation."""
import json, os, sys, time
import numpy as np, xgboost as xgb, torch, torch.nn as nn
from sklearn.feature_selection import mutual_info_classif
from sklearn.metrics import f1_score
from scipy.stats import rankdata

SEED, T, THREADS = 42, 10, 8
torch.set_num_threads(THREADS)
CAP = {0: 300_000, 1: 100_000, 2: 60_000, 3: 60_000}           # sous-echantillonnage, train uniquement
m = np.load('data/proc/meta.npz'); y, split, names = m['y'], m['split'], list(m['names']); K = 8
os.makedirs('data/proc/pred', exist_ok=True); os.makedirs('models', exist_ok=True)
OUT = 'results/train.json'; res = json.load(open(OUT)) if os.path.exists(OUT) else {}
def save(): json.dump(res, open(OUT, 'w'), indent=1)

def capped(idx, seed=SEED, div=1):
    r = np.random.default_rng(seed); out = []
    for c in range(K):
        i = idx[y[idx] == c]; n = CAP.get(c, len(i)) // (div if c in CAP else 1)
        out.append(r.choice(i, n, replace=False) if len(i) > n else i)
    return np.sort(np.concatenate(out))
def weights(yy):                                                   # cout en racine de la frequence inverse
    n = np.bincount(yy, minlength=K); w = np.sqrt(len(yy) / (K * np.maximum(n, 1))); return (w / (w * n).sum() * len(yy)).astype('f4')

def fit_xgb(tag, X, sp, cols):
    tr, va, te = (np.flatnonzero(sp == k) for k in range(3)); a, v = capped(tr), capped(va, div=4); t = time.time()
    clf = xgb.XGBClassifier(n_estimators=600, learning_rate=.1, max_depth=8, min_child_weight=2, subsample=.8, colsample_bytree=.8, tree_method='hist',
                            objective='multi:softprob', eval_metric='mlogloss', early_stopping_rounds=25, n_jobs=THREADS, random_state=SEED)
    clf.fit(X[a][:, cols], y[a], sample_weight=weights(y[a])[y[a]], eval_set=[(X[v][:, cols], y[v])], verbose=False); fit_s = time.time() - t
    pv, pt = (clf.predict_proba(X[i][:, cols]).astype('f4') for i in (va, te))
    np.savez('data/proc/pred/%s.npz' % tag, va=pv, te=pt); clf.save_model('models/%s.json' % tag)
    res[tag] = {'fit_s': fit_s, 'arbres': int(clf.best_iteration + 1), 'n_train': len(a), 'cols': [names[c] for c in cols],
                'val_f1_macro': f1_score(y[va], pv.argmax(1), average='macro', labels=range(K), zero_division=0)}
    save(); print(tag, {k: v for k, v in res[tag].items() if k != 'cols'}, flush=True); return clf, res[tag]['val_f1_macro']

class IDS(nn.Module):
    def __init__(s, d):
        super().__init__(); s.lstm = nn.LSTM(d + 1, 64, num_layers=2, batch_first=True, dropout=.3); s.drop = nn.Dropout(.3); s.fc = nn.Linear(64, K)
    def forward(s, x): return s.fc(s.drop(s.lstm(x)[0][:, -1]))

def gather(X, sq, idx, cols, steps):
    p = sq['rank'][idx][:, None] - np.arange(steps - 1, -1, -1); ok = p >= sq['start'][sq['rank'][idx]][:, None]
    x = X[sq['o'][np.maximum(p, 0)]][..., cols] * ok[..., None]
    return torch.from_numpy(np.concatenate([x, ok[..., None]], 2).astype('f4'))      # derniere voie : masque de remplissage

def fit_lstm(tag, X, sq, cols, steps=T, epochs=12, patience=3):
    torch.manual_seed(SEED); rng = np.random.default_rng(SEED)
    tr, va, te = (np.flatnonzero(split == k) for k in range(3)); a = capped(tr); net = IDS(len(cols)); opt = torch.optim.Adam(net.parameters(), 1e-3)
    loss = nn.CrossEntropyLoss(torch.from_numpy(weights(y[a]))); best, bad, hist, t = -1, 0, [], time.time()
    def proba(idx):
        net.eval()
        with torch.inference_mode(): return np.concatenate([net(gather(X, sq, idx[i:i + 8192], cols, steps)).softmax(1).numpy() for i in range(0, len(idx), 8192)])
    for ep in range(epochs):
        net.train(); pm, tot = rng.permutation(a), 0.
        for i in range(0, len(pm), 1024):
            b = pm[i:i + 1024]; l = loss(net(gather(X, sq, b, cols, steps)), torch.from_numpy(y[b])); opt.zero_grad(); l.backward()
            nn.utils.clip_grad_norm_(net.parameters(), 1.); opt.step(); tot += l.item() * len(b)
        pv = proba(va); f = f1_score(y[va], pv.argmax(1), average='macro', labels=range(K), zero_division=0); hist.append([tot / len(pm), f])
        print(tag, ep, hist[-1], round(time.time() - t), 's', flush=True)
        if f > best: best, bad, bv = f, 0, pv; torch.save(net.state_dict(), 'models/%s.pt' % tag)
        else:
            bad += 1
            if bad >= patience: break
    net.load_state_dict(torch.load('models/%s.pt' % tag)); fit_s = time.time() - t
    np.savez('data/proc/pred/%s.npz' % tag, va=bv, te=proba(te))
    res[tag] = {'fit_s': fit_s, 'hist': hist, 'val_f1_macro': best, 'n_train': len(a), 'steps': steps, 'params': sum(p.numel() for p in net.parameters()), 'cols': [names[c] for c in cols]}; save()

def select(X):
    a = capped(np.flatnonzero(split == 0)); r = np.random.default_rng(SEED)
    s = np.concatenate([r.choice(i, min(len(i), 8000), replace=False) for i in (a[y[a] == c] for c in range(K))]); Z = X[s]
    disc = np.array([len(np.unique(Z[:, j])) <= 10 for j in range(Z.shape[1])])
    Z = Z.astype('f8')
    for j in np.flatnonzero(disc): Z[:, j] = np.unique(Z[:, j], return_inverse=True)[1]      # codes entiers pour les variables discretes
    mi = mutual_info_classif(Z, y[s], discrete_features=disc, random_state=SEED, n_jobs=4)
    C = np.abs(np.nan_to_num(np.corrcoef(np.apply_along_axis(rankdata, 0, Z).T))); kept, drop = [], {}
    for j in np.argsort(-mi):
        q = [i for i in kept if C[i, j] > .95]
        if q: drop[names[j]] = names[q[0]]
        else: kept.append(int(j))
    res['mi'] = {'score': {names[j]: float(mi[j]) for j in np.argsort(-mi)}, 'ordre': [names[j] for j in kept], 'redondantes': drop, 'n': len(s)}; save(); return kept

if __name__ == '__main__':
    X = np.load('data/proc/X.npy', mmap_mode='r'); full = list(range(len(names))); kept = select(X)
    print(len(full), '->', len(kept), res['mi']['ordre'][:20], flush=True)
    _, f_all = fit_xgb('xgb_full', X, split, full); curve = {}
    for k in (5, 10, 15, 20, 30):
        if k < len(kept): curve[k] = fit_xgb('xgb_k%d' % k, X, split, kept[:k])[1]
    top = max(curve.values()); k = min(k for k, f in curve.items() if f >= top - .01)      # plus petit k a moins de 0,01 du meilleur
    res['courbe_k'] = {**{str(a): b for a, b in curve.items()}, 'full': f_all}; res['k'] = k; save(); print('k =', k, res['courbe_k'], flush=True)
    art = [i for i, c in enumerate(names) if c.startswith('Init_Win') or c.startswith('min_seg')]
    fit_xgb('xgb_sans_tcpwin', X, split, [c for c in full if c not in art])
    Xr = np.load('data/proc/X_rand.npy', mmap_mode='r'); fit_xgb('xgb_aleatoire', Xr, m['rsplit'], full); del Xr
    sq = dict(np.load('data/proc/seq_shuf.npz'))
    fit_lstm('lstm_full', X, sq, full); fit_lstm('lstm_red', X, sq, kept[:k]); fit_lstm('lstm_T1', X, sq, full, steps=1)
    fit_lstm('lstm_ordre_fichier', X, dict(np.load('data/proc/seq_file.npz')), full)
