"""Partition stratifiee de blocs temporels entiers en train / validation / test (64/16/20).
Recherche locale sur la table bloc x sous-type. Le critere ne depend que des etiquettes, jamais d'un modele."""
import numpy as np
TARGET = np.array([.64, .16, .20])

def block_split(S, seed=42, restarts=30):
    """S[b, l] = nombre de flux du sous-type l dans le bloc b. Renvoie (affectation 0/1/2 par bloc, critere)."""
    P = S / S.sum(0); nb = (S > 0).sum(0); r = np.random.default_rng(seed); best = None
    must = np.stack([nb >= 1, nb >= 3, nb >= 2])                        # presence exigee : train toujours, test si >= 2 blocs, validation si >= 3
    pen = np.array([4., 1., 3.])[:, None]
    def loss(F): return np.abs(F - TARGET[:, None]).sum() + (pen * (must & (F < 1e-9))).sum()
    for _ in range(restarts):
        a = r.choice(3, len(S), p=TARGET); F = np.stack([P[a == k].sum(0) for k in range(3)]); cur = loss(F); moved = True
        while moved:
            moved = False
            for b in r.permutation(len(S)):
                for k in range(3):
                    if k == a[b]: continue
                    G = F.copy(); G[a[b]] -= P[b]; G[k] += P[b]; v = loss(G)
                    if v < cur - 1e-9: F, cur, moved = G, v, True; a[b] = k
        if best is None or cur < best[1]: best = (a.copy(), float(cur))
    return best
