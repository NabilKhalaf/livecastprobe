# Manuel & Explication Technique du Logiciel — LiveCastProbe

Ce document détaille **l'utilisation terrain de LiveCastProbe** (pour les opérateurs et techniciens vidéo) ainsi que **le fonctionnement interne de ses tests réseau** (pour les ingénieurs broadcast et services informatiques).

---

## 1. Principe du logiciel : Double lecture & Double niveau de validation

Sur les réseaux d'entreprises ou d'administrations, un test de débit classique dans un navigateur web ne garantit pas qu'un direct vidéo passera : la navigation Web peut fonctionner à 200 Mbps alors que le **port 1935 est fermé**, que **l'inspection SSL casse le RTMPS sur le port 443**, ou qu'une règle de sécurité **coupe le flux vidéo au bout de 90 secondes**.

### A. Deux niveaux de lecture (Opérateur Vidéo vs Service Informatique)
1. **Dans l'interface graphique (pour le technicien live) :** Des messages clairs et orientés action avec un bandeau de couleur (**Vert** = Réseau validé, **Orange** = Diffusion possible avec réserves, **Rouge** = Blocage identifié).
2. **Dans le fichier de log (bouton `📁 Logs DSI / IT`) :** Un rapport technique horodaté (`livecastprobe_diag_YYYYMMDD_HHMMSS.log`) contenant toutes les informations nécessaires à un administrateur réseau (résolution DNS, émetteur du certificat X.509 en cas d'interception SSL/DPI, temps de réponse AMF0 RTMP, gigue en ms, journal FFmpeg avec masquage automatique `***` des clés de stream).

### B. Deux niveaux de tests complémentaires
- **Niveau 1 — Diagnostic Rapide (~30 secondes, sans clé requise) :** Teste l'accès Internet, l'absence de portail captif, l'intégrité SSL/TLS sur le port 443, la poignée de main RTMP/RTMPS sur les plateformes publiques (et sur votre serveur personnalisé si vous avez renseigné son URL), la compatibilité SRT (UDP) et le débit Upload soutenu.
- **Niveau 2 — Test de Flux Vidéo Réel & Endurance (15 sec à 3 min, avec clé) :** Génère et pousse en temps réel une mire vidéo HD H.264 + audio AAC via **FFmpeg** vers votre serveur cible pendant plusieurs minutes afin de détecter tout bridage ou coupure tardive par un pare-feu.

---

## 2. Guide d'utilisation terrain

### Utiliser un serveur personnalisé (Wowza, Nginx-RTMP, serveur privé...) sans jamais l'exposer dans le code
1. Dans le champ **`URL du serveur / application`**, saisissez une seule fois l'adresse de base de votre serveur privé (par exemple `rtmps://votre-serveur.domaine.com:443/application/`).
2. Laissez cochée l'option **`Mémoriser sur ce PC`** : l'application enregistrera cette adresse uniquement dans un petit fichier local sur l'ordinateur du technicien (`Documents\LiveCastProbe\local_presets.json`). Ainsi, vos techniciens n'ont pas à la retaper à chaque prestation, et **aucune adresse privée ne figure dans le dépôt public GitHub**.
3. *Note de sécurité :* La **Clé de stream**, elle, n'est **jamais** enregistrée sur le disque et est systématiquement masquée dans les logs.

### Scénario A : Vérification rapide en repérage (Niveau 1 seul)
- Cliquez sur **`1️⃣ Niveau 1 : Diagnostic Rapide (sans clé)`**.
- Si une URL de serveur personnalisé est présente dans le premier champ, le Niveau 1 testera automatiquement ses ports `1935` (RTMP) et `443` (RTMPS) **en plus** de YouTube, Facebook et Twitch, sans avoir besoin de saisir de clé de stream.

### Scénario B : Validation complète avant la prise d'antenne (Niveau 1 + Niveau 2)
1. Vérifiez l'**URL du serveur / application** et saisissez votre **Clé de stream**.
2. Choisissez la durée **`180 secondes (3 min — détecte les coupures pare-feu tardives)`** et le débit correspondant à votre direct (ex. `4500 kbps (1080p)`).
3. Cliquez sur **`🚀 Complet : Niveau 1 + Niveau 2 (Flux Réel)`**.
4. Pendant les 3 minutes d'envoi vidéo, le bandeau affiche la progression seconde par seconde ainsi que le compteur d'**images perdues (`dropped frames`)**.

---

## 3. Fonctionnement technique détaillé des tests

1. **Portail Captif & Proxy Système (`HTTP 80`) :** Vérifie l'accès direct à `http://connectivitycheck.gstatic.com/generate_204` (attend un code strict `204 No Content` sans redirection) et inspecte la configuration proxy de l'OS.
2. **Détection d'Inspection SSL / Pare-feu MITM (`TLS 443`) :** Vérifie la chaîne de certification X.509 native vers le serveur RTMPS cible (ou YouTube RTMPS par défaut). Détecte immédiatement le remplacement de certificat par un équipement DPI (*Fortinet, Zscaler, Palo Alto, Sophos...*).
3. **Poignée de main applicative RTMP / RTMPS (`TCP 1935 & 443`) :** Effectue l'échange binaire `C0/C1 -> S0/S1/S2 -> C2` suivi d'une commande **AMF0 `connect`** valide pour confirmer qu'un pare-feu applicatif ne bloque pas le protocole RTMP sur les ports ouverts, puis ferme proprement la connexion (`TCP FIN`).
4. **Compatibilité SRT / Transport UDP temps réel (`STUN RFC 5389`) :** Valide la traversée NAT UDP bidirectionnelle et mesure la gigue UDP via des requêtes STUN conformes RFC 5389 (`stun.cloudflare.com:3478`, `stun.l.google.com:19302`).
5. **Débit Montant Soutenu & Gigue (`HTTPS Speedtest`) :** Mesure la latence, la gigue (écart-type RTT) et effectue **3 salves consécutives d'Upload** de données aléatoires incompressibles vers `speed.cloudflare.com`, en retenant la valeur minimale garantie des 3 salves.
6. **Endurance Vidéo Réelle (`FFmpeg CBR`) :** Encode à la volée une mire `testsrc` 720p25 en H.264 CBR + tonalité audio AAC 440 Hz. Distingue automatiquement :
   - une **clé refusée par le serveur** (`401/403/publish rejected`),
   - une **coupure réseau/pare-feu en cours de diffusion** (`Broken pipe / Connection reset` après plusieurs dizaines de secondes),
   - un **bridage de bande passante QoS** (`speed < 0.90x` ou pertes d'images).

---

## 4. Emplacement des fichiers sur Windows

- **Exécutable installé :** `C:\Program Files\LiveCastProbe\LiveCastProbe.exe`
- **Binaire FFmpeg embarqué :** `C:\Program Files\LiveCastProbe\bin\ffmpeg.exe` *(ajoutable au `PATH` système via une case à cocher dans l'installateur)*.
- **Logs & Préférences locales :** `Documents\LiveCastProbe\logs\` (ou `./logs/` à côté du `.exe` en version Portable).
