# LiveCastProbe — Live Stream Network Readiness & Endurance Tester

**LiveCastProbe** est un outil open source de **diagnostic réseau pré-live** et de **test d'endurance vidéo réel** conçu pour les techniciens audiovisuels, régies de diffusion en direct et intégrateurs broadcast.

Il permet de vérifier rapidement sur site qu'un réseau tiers (entreprise, collectivité, mairie, centre de congrès, site événementiel) autorise la diffusion vidéo en direct sans blocage ni coupure tardive vers :
- **YouTube Live** (`a.rtmp.youtube.com` (TCP 1935 RTMP) & `a.rtmps.youtube.com` (TCP 443 RTMPS))
- **Facebook Live** (`live-api-s.facebook.com` — TCP 443 RTMPS)
- **Twitch** (`live-cdg.twitch.tv` — TCP 1935 RTMP)
- **N'importe quel serveur privé personnalisé** (Wowza Streaming Engine, Nginx-RTMP, Nimble, MediaMTX, Red5, serveur SRT...) saisi par l'opérateur
- **Flux SRT / WebRTC** (validation du transport UDP bidirectionnel temps réel via STUN RFC 5389)

---

## 📦 Téléchargement & Installation (Windows 10 / 11)

Rendez-vous dans l'onglet **[Releases](../../releases)** à droite de cette page GitHub et téléchargez :
1. **`LiveCastProbe-Setup-v1.3.1.exe`** *(Recommandé)* : Installateur Windows complet tout-en-un. Il installe automatiquement l'application, intègre **FFmpeg** (aucune installation manuelle requise), crée les raccourcis Bureau / Menu Démarrer et propose d'ajouter FFmpeg au `PATH` Windows.
2. **`LiveCastProbe-Portable-v1.3.1.zip`** : Version portable sans installation (exécutable directement depuis une clé USB d'intervention).

👉 **Manuel complet d'utilisation et d'architecture technique : [`docs/README_LOGICIEL.md`](docs/README_LOGICIEL.md)**

---

## 📋 Fiche Prérequis Réseau (À transmettre au service informatique / DSI du lieu avant l'événement)

> **Madame, Monsieur le Responsable Informatique / Réseau,**
> Dans le cadre d'une prestation de diffusion vidéo en direct sur votre site, merci de bien vouloir vérifier que l'accès réseau filaire (prise RJ45) mis à disposition de la régie audiovisuelle respecte les prérequis techniques ci-dessous :

### 1. Bande passante & Qualité de service (QoS)
- **Connexion filaire Ethernet RJ45** recommandée (éviter les réseaux Wi-Fi invités mutualisés avec le public).
- **Débit montant (Upload) dédié minimum :** **8 Mbps constants** pour un flux Full HD 1080p (idéalement **15 à 20 Mbps** pour du multistreaming ou flux de secours).
- **Gigue (Jitter) :** `< 30 ms` | **Perte de paquets :** `0 %`.
- **Absence de quota de session ou d'étranglement (Traffic Shaping) :** Un direct vidéo maintient une session TCP ou UDP continue à débit constant (3 à 8 Mbps) pendant plusieurs heures.

### 2. Ouverture des ports sortants (Egress Firewall Rules)

| Protocole | Port | Transport | Destinations cibles | Usage |
| :--- | :---: | :---: | :--- | :--- |
| **RTMP** | `1935` | **TCP** | Serveur d'ingest vidéo dédié, `a.rtmp.youtube.com`, `*.twitch.tv` | Diffusion vidéo live standard |
| **RTMPS / HTTPS** | `443` | **TCP** | Serveur d'ingest vidéo dédié, `a.rtmp.youtube.com`, `live-api-s.facebook.com`, `*.cloudflare.com` | Diffusion vidéo chiffrée TLS & API plateformes |
| **HTTP** | `80` | **TCP** | Accès Web standard | Vérification de connectivité (hors portail captif) |
| **SRT / STUN** *(optionnel)* | `3478`, `19302` ou port UDP dédié | **UDP** | Serveurs de contribution SRT / STUN | Uniquement si une liaison SRT basse latence est prévue |

### 3. Points de vigilance Pare-feu / Sécurité (Causes fréquentes de coupure en direct)
1. **Exemption d'Inspection SSL / TLS Deep Packet Inspection (DPI / MITM) :**
   Les pare-feux d'entreprise (*FortiGate, Palo Alto, Zscaler, Sophos, Stormshield...*) qui déchiffrent et re-signent à la volée les certificats TLS sur le port `443` provoquent le **blocage immédiat ou la coupure au bout de 1 à 3 minutes** des flux **RTMPS** (Facebook Live et serveurs privés en SSL). Une exemption d'inspection SSL (*SSL Deep Inspection Bypass*) est nécessaire pour l'adresse IP de la régie vidéo ou vers les domaines de diffusion utilisés.
2. **Accès direct sans Portail Captif ni Proxy HTTP authentifié :**
   Les encodeurs matériels et protocoles RTMP/SRT ne prennent pas en charge les proxys HTTP d'entreprise (`WPAD` / authentification NTLM) ni les portails captifs par navigateur.

---

## 🛡️ Conformité Sécurité & Antivirus (Note pour les équipes SOC / IT)

- **Aucun scan agressif :** `LiveCastProbe` n'effectue aucun balayage de ports parallèle (*Port Scan*) ni envoi de paquets bruts arbitraires. Les vérifications s'exécutent séquentiellement avec temporisation (`450 ms`) via des poignées de main applicatives conformes aux RFC (HTTP/1.1, TLS 1.2/1.3 OS natif, AMF0 RTMP, STUN RFC 5389), identiques au comportement normal d'OBS Studio ou d'un encodeur matériel.
- **Protection des clés de stream :** Aucune adresse privée ni aucun secret n'est codé en dur. Les clés de diffusion saisies par l'opérateur ne sont jamais écrites en clair sur le disque et sont automatiquement masquées (`***`) dans les fichiers de logs.
- **Open Source & Transparent :** Code source 100 % Python standard (aucune dépendance tierce opaque), compilé sans compression UPX via GitHub Actions.

---

## 🛠️ Développement & Compilation locale (Windows)

### Prérequis
- **Python 3.11 ou 3.12** (64-bit) — l'application utilise exclusivement la bibliothèque standard Python. Seul `pyinstaller` est utilisé pour générer le `.exe`.
- **[Inno Setup 6](https://jrsoftware.org/isinfo.php)** pour compiler l'installateur Windows `Setup.exe`.

### Exécuter depuis les sources
```powershell
python src\stream_checker.py
```

### Générer l'exécutable + FFmpeg + l'installateur Windows `Setup.exe`
```powershell
powershell -ExecutionPolicy Bypass -File installer\build_all_windows.ps1
```

Les paquets générés se trouvent dans `release_output\` :
- `LiveCastProbe-Setup-v1.3.1.exe` (Installateur complet incluant FFmpeg)
- `LiveCastProbe-Portable-v1.3.1.zip` (Archive portable autonome incluant FFmpeg)

---

## 📄 Licence
Distribué sous licence open source **MIT**.
