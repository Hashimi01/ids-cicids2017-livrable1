"""Dictionnaire exhaustif des 85 colonnes de CIC-IDS2017 (type, interpretation reseau, sort dans la chaine)."""
import json
CO, DI, CA, ID = 'Numérique continu', 'Numérique discret', 'Catégoriel', 'Catégoriel (identifiant)'
D = {
'Flow ID': (ID, 'Identifiant du flux : IP, ports et protocole concaténés'), 'Source IP': (ID, 'Adresse IP source'), 'Source Port': (ID, 'Port source, le plus souvent éphémère'),
'Destination IP': (ID, 'Adresse IP de destination'), 'Destination Port': (ID, 'Port de destination (service visé)'), 'Protocol': (CA, 'Protocole IP : 6 = TCP, 17 = UDP, 0 = autre'),
'Timestamp': ('Numérique discret (horodatage)', 'Date et heure de début du flux'), 'Flow Duration': (CO, 'Durée du flux (µs)'),
'Total Fwd Packets': (DI, 'Nombre de paquets aller (initiateur vers répondeur)'), 'Total Backward Packets': (DI, 'Nombre de paquets retour'),
'Total Length of Fwd Packets': (CO, 'Volume total aller (octets)'), 'Total Length of Bwd Packets': (CO, 'Volume total retour (octets)')}
ST = {'Max': 'maximale', 'Min': 'minimale', 'Mean': 'moyenne', 'Std': '(écart-type)'}
for s, f in (('Fwd', 'aller'), ('Bwd', 'retour')):
    for k in ('Max', 'Min', 'Mean', 'Std'): D[f'{s} Packet Length {k}'] = (CO, f'Écart-type de la taille des paquets {f} (octets)' if k == 'Std' else f'Taille {ST[k]} des paquets {f} (octets)')
D['Flow Bytes/s'] = (CO, 'Débit du flux (octets/s)'); D['Flow Packets/s'] = (CO, 'Débit du flux (paquets/s)')
for s, f in (('Flow', 'tous sens confondus'), ('Fwd', 'sens aller'), ('Bwd', 'sens retour')):
    if s != 'Flow': D[f'{s} IAT Total'] = (CO, f'Somme des temps inter-arrivée, {f} (µs)')
    for k in ('Mean', 'Std', 'Max', 'Min'): D[f'{s} IAT {k}'] = (CO, f'Écart-type de la durée entre deux paquets successifs, {f} (µs)' if k == 'Std' else f'Durée {ST[k]} entre deux paquets successifs, {f} (µs)')
for fl, t in (('PSH', 'remise immédiate des données'), ('URG', 'données urgentes')):
    for s, f in (('Fwd', 'aller'), ('Bwd', 'retour')): D[f'{s} {fl} Flags'] = (DI, f'Drapeau TCP {fl} ({t}) dans le sens {f}' + (' ; sens douteux, voir 1.3' if s == 'Fwd' else ''))
D['Fwd Header Length'] = (DI, 'Octets d’en-tête cumulés, aller'); D['Bwd Header Length'] = (DI, 'Octets d’en-tête cumulés, retour')
D['Fwd Packets/s'] = (CO, 'Paquets aller par seconde'); D['Bwd Packets/s'] = (CO, 'Paquets retour par seconde')
D['Min Packet Length'] = (CO, 'Plus petite taille de paquet du flux (octets)'); D['Max Packet Length'] = (CO, 'Plus grande taille de paquet du flux (octets)')
D['Packet Length Mean'] = (CO, 'Taille moyenne des paquets (octets)'); D['Packet Length Std'] = (CO, 'Écart-type de la taille des paquets'); D['Packet Length Variance'] = (CO, 'Variance de la taille des paquets')
for fl, t in (('FIN', 'fin de connexion'), ('SYN', 'ouverture de connexion'), ('RST', 'réinitialisation'), ('PSH', 'remise immédiate'), ('ACK', 'acquittement'), ('URG', 'données urgentes'), ('CWE', 'CWR, réduction de la fenêtre de congestion'), ('ECE', 'écho de congestion ECN')):
    D[f'{fl} Flag Count'] = (DI, f'Compteur du drapeau TCP {fl} ({t})')
D['Down/Up Ratio'] = (CO, 'Rapport entre trafic retour et trafic aller'); D['Average Packet Size'] = (CO, 'Taille moyenne d’un paquet (octets)')
D['Avg Fwd Segment Size'] = (CO, 'Taille moyenne des segments aller (octets)'); D['Avg Bwd Segment Size'] = (CO, 'Taille moyenne des segments retour (octets)')
D['Fwd Header Length.1'] = (DI, 'Copie de Fwd Header Length (défaut du fichier d’origine)')
for s, f in (('Fwd', 'aller'), ('Bwd', 'retour')):
    D[f'{s} Avg Bytes/Bulk'] = (CO, f'Octets moyens par rafale, {f}'); D[f'{s} Avg Packets/Bulk'] = (CO, f'Paquets moyens par rafale, {f}'); D[f'{s} Avg Bulk Rate'] = (CO, f'Débit moyen des rafales, {f}')
for s, f in (('Fwd', 'aller'), ('Bwd', 'retour')):
    D[f'Subflow {s} Packets'] = (DI, f'Paquets moyens par sous-flux, {f}'); D[f'Subflow {s} Bytes'] = (DI, f'Octets moyens par sous-flux, {f}')
D['Init_Win_bytes_forward'] = (DI, 'Fenêtre TCP initiale, aller (octets) ; -1 = sans objet'); D['Init_Win_bytes_backward'] = (DI, 'Fenêtre TCP initiale, retour (octets) ; -1 = sans objet')
D['act_data_pkt_fwd'] = (DI, 'Paquets aller portant au moins un octet de données'); D['min_seg_size_forward'] = (DI, 'Plus petite taille d’en-tête de segment observée, aller (octets)')
for s, f in (('Active', 'd’activité avant inactivité'), ('Idle', 'd’inactivité avant reprise')):
    for k in ('Mean', 'Std', 'Max', 'Min'): D[f'{s} {k}'] = (CO, f'Écart-type de la durée {f} (µs)' if k == 'Std' else f'Durée {ST[k]} {f} (µs)')
D['Label'] = (CA, 'Étiquette : trafic bénin ou type d’attaque (cible)')

def table(red):
    p = json.load(open('results/prepare.json', encoding='utf8')); rows = []
    for c, (t, i) in D.items():
        if c == 'Label': s = 'Cible'
        elif t == ID or c == 'Timestamp': s = 'Éliminé (fuite)'
        elif c == 'Protocol': s = 'Encodé : ' + ', '.join(v + (' (réduit)' if v in red else '') for v in ('Proto_TCP', 'Proto_UDP') if v in p['variables'])
        elif c == 'Fwd Header Length.1': s = 'Éliminé (copie)'
        elif c in p['constantes']: s = 'Éliminé (constant)'
        elif c in p['dupliquees']: s = 'Éliminé (= %s)' % p['dupliquees'][c]
        else: assert c in p['variables'], c; s = 'Conservé (sous-ensemble réduit)' if c in red else 'Conservé'
        rows.append((c, t, i, s))
    return rows
if __name__ == '__main__':
    import pyarrow.parquet as pq, glob, collections
    raw = [c.strip() for c in pq.ParquetFile(sorted(glob.glob('data/raw/*.parquet'))[0]).schema_arrow.names]   # schema seul, aucune donnee chargee
    print(len(raw), len(D), 'manquants', set(raw) - set(D), 'en trop', set(D) - set(raw)); r = table(json.load(open('results/train.json'))['xgb_k20']['cols'])
    print(collections.Counter(x[3].split(' (')[0] for x in r)); print([x for x in r if x[0] in ('Protocol', 'SYN Flag Count')])
