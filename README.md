# HISN (حصن) — MVP

Hygiène cyber pour TPE/PME algériennes. Trois fonctions :

1. **Domaines** : preuve de propriété (TXT DNS `_hisn-verify.<domaine>` **ou** fichier `/.well-known/hisn-verify.txt`). Aucun scan sans preuve (valable 30 jours).
2. **Scan passif** : 17 contrôles notés sur 100 (HTTPS/TLS/certificat, en-têtes de sécurité, cookies, SPF/DMARC/DKIM, ports à risque en simple connexion TCP). Conseils FR/AR pour chaque point.
3. **Vérificateur de messages** : détecte phishing/arnaques (FR, AR, darija) = règles (75 %) + modèle ML TF‑IDF/LogReg (25 %).

Interface web bilingue FR/AR (RTL) servie à la racine.

## Lancer
```bash
pip install -r requirements.txt
python scripts/train_model.py        # (re)génère data/phish_model.joblib
uvicorn app.main:app --port 8000     # http://localhost:8000
python -m pytest -q                  # 53 tests
```
Docker : `docker build -t hisn . && docker run -p 8000:8000 hisn`

## API
`GET /api/health` · `POST /api/domains {domain}` · `GET /api/domains/{id}` · `POST /api/domains/{id}/verify` · `POST /api/scans {domain_id}` (202) · `GET /api/scans/{id}` · `POST /api/messages/check {text}`
Documentation interactive : `/docs`.

## Variables d'environnement
`HISN_DB`, `HISN_MODEL`, `HISN_VERIFY_TTL_DAYS`, `HISN_MAX_SCANS_PER_HOUR`, `HISN_MAX_CHECKS_PER_MIN`, `HISN_DNS_TIMEOUT`, `HISN_NET_TIMEOUT`.
**Réservées aux tests locaux (ne jamais activer en production)** : `HISN_DEV_ALLOW_PRIVATE`, `HISN_DEV_CA_FILE`, `HISN_DEV_HTTPS_PORT`, `HISN_DEV_HTTP_PORT`.

## Éthique et sécurité
- Scan uniquement des domaines dont la propriété est prouvée ; scan **passif** (pas d'exploitation, pas de brute force, ports = simple connect).
- Garde SSRF : résolution DNS côté serveur, refus des IP non publiques, connexion épinglée sur l'IP validée (redirections revérifiées).
- CSP stricte, pas d'`innerHTML`, limitation de débit.

## Limites (honnêteté)
- Pas de comptes/authentification : les identifiants de domaine/scan servent de capacité d'accès. À ajouter avant tout usage réel.
- Limiteur de débit en mémoire (un seul processus) ; SQLite.
- **Données d'entraînement ML synthétiques** (44 modèles de messages × variantes) : les métriques de validation croisée (~98 %) sont optimistes. Ajoutez de vrais messages dans `data/messages_real.csv` (colonnes `text,label`) puis relancez `scripts/train_model.py`.
- Liste de marques (`data/brands.json`) à vérifier/compléter. Le scan DKIM teste 12 sélecteurs courants seulement (un « non trouvé » n'est pas une preuve d'absence).
- Ce n'est pas un audit de sécurité ni un avis juridique (Loi 18‑07).
