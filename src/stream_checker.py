import os
import re
import sys
import ssl
import json
import time
import struct
import socket
import logging
import statistics
import subprocess
import threading
import http.client
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from urllib.parse import urlparse
import urllib.request
import tkinter as tk
from tkinter import ttk, scrolledtext, messagebox

# ================= CONFIGURATION GÉNÉRALE =================
APP_NAME = "LiveCastProbe"
APP_VERSION = "1.3.1"
USER_AGENT = f"{APP_NAME}-NetworkDiag/{APP_VERSION}"

# Pause douce entre chaque connexion réseau pour ne jamais déclencher d'alerte IDS/IPS (anti-PortScan)
POLITE_DELAY_SEC = 0.40

# Plateformes publiques standards testées par défaut au Niveau 1 (100% neutre)
# Note : YouTube utilise a.rtmp.youtube.com pour RTMP (1935) et a.rtmps.youtube.com pour RTMPS (443)
PUBLIC_TARGETS = [
    {"name": "YouTube Live (RTMP - Port 1935)", "host": "a.rtmp.youtube.com", "port": 1935, "proto": "rtmp", "app": "live2"},
    {"name": "YouTube Live (RTMPS - Port 443)", "host": "a.rtmps.youtube.com", "port": 443, "proto": "rtmps", "app": "live2"},
    {"name": "Facebook Live (RTMPS - Port 443)", "host": "live-api-s.facebook.com", "port": 443, "proto": "rtmps", "app": "rtmp"},
    {"name": "Twitch Ingest Europe (RTMP - Port 1935)", "host": "live-cdg.twitch.tv", "port": 1935, "proto": "rtmp", "app": "app"},
]

MIN_UPLOAD_MBPS = 6.0
MAX_JITTER_MS = 30.0

# ================= GESTION DES DOSSIERS, CONFIG LOCALE & LOGS =================
if getattr(sys, "frozen", False):
    BASE_DIR = os.path.dirname(sys.executable)
else:
    BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def resolve_writable_app_dir():
    """
    Utilise le dossier local si accessible en écriture (mode portable sur clé USB),
    sinon bascule dans Documents\LiveCastProbe (mode installé dans Program Files).
    """
    local_logs = os.path.join(BASE_DIR, "logs")
    try:
        os.makedirs(local_logs, exist_ok=True)
        test_file = os.path.join(local_logs, ".write_test")
        with open(test_file, "w", encoding="utf-8") as f:
            f.write("ok")
        os.remove(test_file)
        return BASE_DIR
    except Exception:
        user_dir = os.path.join(os.path.expanduser("~"), "Documents", APP_NAME)
        os.makedirs(os.path.join(user_dir, "logs"), exist_ok=True)
        return user_dir


DATA_DIR = resolve_writable_app_dir()
LOG_DIR = os.path.join(DATA_DIR, "logs")
os.makedirs(LOG_DIR, exist_ok=True)
CONFIG_FILE = os.path.join(DATA_DIR, "local_presets.json")
LOG_FILE = os.path.join(LOG_DIR, f"livecastprobe_diag_{datetime.now().strftime('%Y%m%d_%H%M%S')}.log")

logger = logging.getLogger(APP_NAME)
logger.setLevel(logging.DEBUG)
fh = logging.FileHandler(LOG_FILE, encoding="utf-8")
fh.setFormatter(logging.Formatter("%(asctime)s | %(levelname)-7s | %(message)s"))
logger.addHandler(fh)


def load_local_config() -> dict:
    """Charge l'URL de serveur personnalisé mémorisée localement sur le PC du technicien (jamais sur GitHub)."""
    if os.path.isfile(CONFIG_FILE):
        try:
            with open(CONFIG_FILE, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            pass
    return {"base_url": "", "bitrate_idx": 1, "duration_idx": 2}


def save_local_config(base_url: str, bitrate_idx: int, duration_idx: int):
    """Sauvegarde localement l'URL de base (sans la clé secrète) pour éviter aux équipes de la retaper."""
    try:
        with open(CONFIG_FILE, "w", encoding="utf-8") as f:
            json.dump(
                {"base_url": base_url.strip(), "bitrate_idx": bitrate_idx, "duration_idx": duration_idx},
                f, indent=2
            )
    except Exception as e:
        logger.debug(f"[CONFIG] Impossible d'enregistrer le preset local : {e}")


def mask_sensitive_url(text: str, stream_key: str = "") -> str:
    """Masque les identifiants user:pass et la clé de stream dans les logs exportables."""
    masked = re.sub(r"(://[^:/\s]+:)([^@\s]+)(@)", r"\1***\3", text)
    if stream_key and len(stream_key) >= 3:
        visible = stream_key[:2] + "***"
        masked = masked.replace(stream_key, visible)
    return masked


def parse_base_server_info(base_url: str):
    """Extrait (scheme, host, port, app_name) d'une URL de serveur RTMP/RTMPS/SRT personnalisée."""
    raw = base_url.strip()
    if not raw:
        return None
    if "://" not in raw:
        raw = "rtmp://" + raw
    parsed = urlparse(raw)
    scheme = parsed.scheme.lower()
    host = parsed.hostname
    if not host or scheme not in ("rtmp", "rtmps", "srt"):
        return None
    default_ports = {"rtmp": 1935, "rtmps": 443, "srt": 9000}
    port = parsed.port or default_ports[scheme]
    parts = [p for p in parsed.path.split("/") if p]
    app_name = parts[0] if parts else "live"
    return {"scheme": scheme, "host": host, "port": port, "app": app_name, "normalized_base": raw.rstrip("/") + "/"}


def classify_ssl_error(err: ssl.SSLCertVerificationError, host: str) -> tuple:
    """Distingue un vrai remplacement de certificat par pare-feu (MITM/DPI) d'une erreur de nom de domaine."""
    msg = str(err).lower()
    if "hostname mismatch" in msg or "ip address mismatch" in msg or "doesn't match" in msg:
        return (
            "WARN",
            f"Certificat SSL de {host} non concordant avec ce nom d'hôte (vérifiez l'URL exacte du serveur RTMPS).",
            f"Hostname mismatch sur {host} ({err})"
        )
    return (
        "FAIL",
        f"Le pare-feu du lieu inspecte et modifie les connexions chiffrées vers {host} (bloque RTMPS / Facebook Live).",
        f"INSPECTION SSL (MITM / DPI) DÉTECTÉE sur {host} | Erreur X.509: {err} | Action DSI: SSL Deep Inspection Bypass requis."
    )


# ================= NIVEAU 1 : DIAGNOSTIC RÉSEAU & PROTOCOLES (SANS CLÉ) =================

def test_captive_portal():
    test_url = "http://connectivitycheck.gstatic.com/generate_204"
    proxies = urllib.request.getproxies()
    logger.info(f"[HTTP/PORTAIL] Vérification accès direct via {test_url} | Proxy OS={proxies or 'Aucun'}")
    try:
        req = urllib.request.Request(test_url, headers={"User-Agent": USER_AGENT})
        with urllib.request.urlopen(req, timeout=5) as resp:
            status = resp.status
            final_url = resp.geturl()
            if status == 204 and final_url == test_url:
                if proxies:
                    logger.warning(f"[HTTP/PORTAIL] Accès 204 OK mais Proxy système configuré: {proxies}")
                    return "WARN", "Internet fonctionne, mais un proxy d'entreprise est actif sur ce PC (peut bloquer l'encodeur vidéo)."
                logger.info("[HTTP/PORTAIL] Accès HTTP 204 direct validé (aucun portail captif).")
                return "OK", "Accès Internet direct validé (pas de portail Wi-Fi bloquant)."
            logger.warning(f"[HTTP/PORTAIL] Redirection détectée vers {final_url} (HTTP {status})")
            return "FAIL", "Portail Wi-Fi détecté : ouvrez une page Internet pour valider l'accès réseau du lieu."
    except Exception as e:
        logger.error(f"[HTTP/PORTAIL] Échec HTTP port 80 : {type(e).__name__}: {e}")
        return "FAIL", "Navigation Web (port 80) bloquée ou absence de connexion Internet."


def test_ssl_inspection(host="a.rtmps.youtube.com", port=443):
    logger.info(f"[TLS/DPI] Contrôle d'intégrité du certificat SSL sur {host}:{port}")
    ctx = ssl.create_default_context()
    try:
        t0 = time.perf_counter()
        with socket.create_connection((host, port), timeout=5) as raw_sock:
            with ctx.wrap_socket(raw_sock, server_hostname=host) as ssock:
                ms = (time.perf_counter() - t0) * 1000
                cert = ssock.getpeercert()
                issuer = dict(x[0] for x in cert.get("issuer", []))
                org = issuer.get("organizationName", "Inconnu")
                cn = issuer.get("commonName", "Inconnu")
                logger.info(f"[TLS/DPI] Certificat authentique sur {host}:{port} ({ssock.version()}, {ms:.1f}ms) | Émetteur: {org} ({cn})")
                return "OK", f"Connexion sécurisée ({host}:443) intègre : aucun déchiffrement abusif par le pare-feu."
    except ssl.SSLCertVerificationError as e:
        st, user_msg, log_msg = classify_ssl_error(e, host)
        if st == "FAIL":
            logger.critical(f"[TLS/DPI] {log_msg}")
        else:
            logger.warning(f"[TLS/DPI] {log_msg}")
        return st, user_msg
    except Exception as e:
        logger.error(f"[TLS/DPI] Échec connexion TLS {host}:{port} -> {type(e).__name__}: {e}")
        return "FAIL", f"Le port sécurisé 443 vers {host} est fermé sur ce réseau."


def build_rtmp_connect_amf0(app_name: str, tc_url: str) -> bytes:
    def s_amf(val: str) -> bytes:
        b = val.encode("utf-8")
        return b"\x02" + struct.pack(">H", len(b)) + b

    def prop_amf(k: str, v: bytes) -> bytes:
        kb = k.encode("utf-8")
        return struct.pack(">H", len(kb)) + kb + v

    payload = (
        s_amf("connect")
        + b"\x00" + struct.pack(">d", 1.0)
        + b"\x03"
        + prop_amf("app", s_amf(app_name))
        + prop_amf("tcUrl", s_amf(tc_url))
        + prop_amf("flashVer", s_amf("FMLE/3.0 (compatible; FMSc/1.0)"))
        + prop_amf("type", s_amf("nonprivate"))
        + b"\x00\x00\x09"
    )
    header = b"\x03\x00\x00\x00" + len(payload).to_bytes(3, "big") + b"\x14\x00\x00\x00\x00"
    out = []
    for idx in range(0, len(payload), 128):
        out.append((header if idx == 0 else b"\xc3") + payload[idx:idx + 128])
    return b"".join(out)


def recv_exact(sock, size: int) -> bytes:
    buf = bytearray()
    while len(buf) < size:
        chunk = sock.recv(size - len(buf))
        if not chunk:
            raise ConnectionError("Session TCP coupée par l'hôte distant ou un équipement de sécurité")
        buf.extend(chunk)
    return bytes(buf)


def test_rtmp_handshake_and_connect(name: str, host: str, port: int, use_ssl: bool, app_name: str):
    proto = "RTMPS" if use_ssl else "RTMP"
    tc_url = f"{proto.lower()}://{host}:{port}/{app_name}"
    logger.info(f"[{proto}] Test poignée de main applicative vers {name} ({tc_url})")

    try:
        ip = socket.gethostbyname(host)
    except Exception as e:
        logger.error(f"[{proto}] Échec DNS sur {host} : {e}")
        return "FAIL", f"{name} : adresse '{host}' introuvable (filtrage DNS ou erreur de saisie)."

    try:
        t0 = time.perf_counter()
        raw_sock = socket.create_connection((ip, port), timeout=5)
        raw_sock.settimeout(5)
        sock = ssl.create_default_context().wrap_socket(raw_sock, server_hostname=host) if use_ssl else raw_sock

        with sock:
            c1 = struct.pack(">II", int(time.time()) & 0xFFFFFFFF, 0) + os.urandom(1528)
            sock.sendall(b"\x03" + c1)

            s0 = recv_exact(sock, 1)
            if s0 != b"\x03":
                logger.error(f"[{proto}] Octet S0 inattendu ({s0!r}) sur {host}:{port} -> Filtrage applicatif.")
                return "FAIL", f"{name} : le port {port} est ouvert mais le pare-feu bloque le protocole vidéo."

            s1 = recv_exact(sock, 1536)
            _s2 = recv_exact(sock, 1536)
            sock.sendall(s1 + build_rtmp_connect_amf0(app_name, tc_url))

            resp = sock.recv(2048)
            ms = (time.perf_counter() - t0) * 1000
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except Exception:
                pass

            if resp:
                preview = "".join(chr(b) if 32 <= b < 127 else "." for b in resp[:240])
                logger.info(f"[{proto}] Dialogue AMF0 validé sur {host}:{port}/{app_name} en {ms:.1f}ms | Réponse: {preview}")
                return "OK", f"{name} : port ouvert et dialogue vidéo initial accepté ({ms:.0f} ms)."
            logger.warning(f"[{proto}] Handshake TCP OK mais silence applicatif après AMF0 connect sur {host}:{port}")
            return "WARN", f"{name} : port ouvert, mais réponse applicative incomplète (lancez le Niveau 2 pour confirmer)."

    except ssl.SSLCertVerificationError as e:
        st, user_msg, log_msg = classify_ssl_error(e, host)
        logger.error(f"[{proto}] {log_msg}")
        return st, f"{name} : {user_msg}"
    except Exception as e:
        logger.error(f"[{proto}] Échec sur {host}:{port} -> {type(e).__name__}: {e}")
        return "FAIL", f"{name} bloqué (port {port} fermé ou filtré)."


def test_srt_capability_stun():
    """Valide le transport UDP bidirectionnel temps réel (requis par SRT) via une requête STUN RFC 5389 propre."""
    servers = [("stun.cloudflare.com", 3478), ("stun.l.google.com", 19302)]
    logger.info("[SRT/UDP] Test de transport UDP temps réel via STUN standard (RFC 5389)")
    rtts = []

    for host, port in servers:
        try:
            ip = socket.gethostbyname(host)
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
                s.settimeout(2.0)
                for _ in range(4):
                    tx = os.urandom(12)
                    pkt = struct.pack(">HHI", 0x0001, 0x0000, 0x2112A442) + tx
                    t0 = time.perf_counter()
                    s.sendto(pkt, (ip, port))
                    data, _ = s.recvfrom(1024)
                    if len(data) >= 20 and data[:2] == b"\x01\x01" and data[8:20] == tx:
                        rtts.append((time.perf_counter() - t0) * 1000)
                    time.sleep(0.1)
            if rtts:
                avg_ms = statistics.mean(rtts)
                jit_ms = statistics.stdev(rtts) if len(rtts) > 1 else 0.0
                logger.info(f"[SRT/UDP] Transport UDP bidirectionnel OK via {host}:{port} | RTT={avg_ms:.1f}ms | Jitter={jit_ms:.2f}ms")
                return "OK", f"Compatibilité SRT (flux UDP basse latence) validée ({avg_ms:.0f} ms, gigue UDP {jit_ms:.1f} ms)."
        except Exception as e:
            logger.debug(f"[SRT/UDP] Sonde STUN {host}:{port} sans réponse : {e}")

    logger.warning("[SRT/UDP] Flux UDP bloqués par le pare-feu -> SRT inutilisable sur ce réseau.")
    return "WARN", "Les flux UDP sont bloqués sur ce réseau : n'utilisez pas le SRT ici, privilégiez le RTMP ou RTMPS."


def _download_worker(host: str, ctx: ssl.SSLContext, duration_sec: float) -> int:
    """Télécharge en continu pendant duration_sec sur une connexion HTTPS déjà établie (Keep-Alive)."""
    total_bytes = 0
    conn = http.client.HTTPSConnection(host, 443, timeout=10, context=ctx)
    try:
        conn.connect()
        deadline = time.perf_counter() + duration_sec
        while time.perf_counter() < deadline:
            conn.request("GET", "/__down?bytes=10000000", headers={"User-Agent": USER_AGENT, "Connection": "keep-alive"})
            resp = conn.getresponse()
            while True:
                data = resp.read(262144)
                if not data:
                    break
                total_bytes += len(data)
                if time.perf_counter() >= deadline:
                    return total_bytes
    except Exception:
        pass
    finally:
        try:
            conn.close()
        except Exception:
            pass
    return total_bytes


def _upload_worker(host: str, ctx: ssl.SSLContext, chunk: bytes, duration_sec: float) -> tuple:
    """Envoie des blocs en continu sur une connexion HTTPS déjà établie (exclut le handshake TLS du calcul de débit)."""
    total_bytes = 0
    transfer_sec = 0.0
    conn = http.client.HTTPSConnection(host, 443, timeout=15, context=ctx)
    try:
        conn.connect()
        deadline = time.perf_counter() + duration_sec
        headers = {
            "User-Agent": USER_AGENT,
            "Content-Type": "application/octet-stream",
            "Connection": "keep-alive",
        }
        while time.perf_counter() < deadline:
            t0 = time.perf_counter()
            conn.request("POST", "/__up", body=chunk, headers=headers)
            resp = conn.getresponse()
            resp.read()
            dt = time.perf_counter() - t0
            total_bytes += len(chunk)
            transfer_sec += dt
    except Exception:
        pass
    finally:
        try:
            conn.close()
        except Exception:
            pass
    return total_bytes, transfer_sec


def test_http_speed_and_jitter():
    """
    Mesure fiable de la latence, de la gigue (Jitter), du Download et de l'Upload soutenu via speed.cloudflare.com :
    - Latence & Jitter mesurés sur une connexion HTTPS persistante (Keep-Alive) afin d'exclure le bruit des handshakes TLS.
    - Download et Upload mesurés en multi-flux (4 connexions parallèles pendant 3.5-4s) sur sockets pré-connectés.
    """
    host = "speed.cloudflare.com"
    ctx = ssl.create_default_context()
    logger.info(f"[SPEEDTEST] Démarrage mesure persistante (Keep-Alive + Multi-flux) sur {host}")

    pings = []
    conn = http.client.HTTPSConnection(host, 443, timeout=6, context=ctx)
    try:
        conn.connect()
        conn.request("GET", "/__down?bytes=0", headers={"User-Agent": USER_AGENT, "Connection": "keep-alive"})
        conn.getresponse().read()

        for _ in range(8):
            t0 = time.perf_counter()
            conn.request("GET", "/__down?bytes=0", headers={"User-Agent": USER_AGENT, "Connection": "keep-alive"})
            conn.getresponse().read()
            pings.append((time.perf_counter() - t0) * 1000)
            time.sleep(0.05)
    except Exception as e:
        logger.error(f"[SPEEDTEST] Échec mesure latence/gigue Keep-Alive : {e}")
        return "FAIL", "Impossible de mesurer la vitesse de connexion Internet."
    finally:
        try:
            conn.close()
        except Exception:
            pass

    if len(pings) < 3:
        return "FAIL", "Mesure de latence incomplète (connexion instable ou bloquée)."

    ping_median = statistics.median(pings)
    diffs = [abs(pings[i] - pings[i - 1]) for i in range(1, len(pings))]
    jitter_ms = statistics.mean(diffs) if diffs else 0.0
    logger.debug(f"[SPEEDTEST] Échantillons RTT Keep-Alive (ms) : {[round(p, 1) for p in pings]}")

    down_mbps = 0.0
    try:
        t0 = time.perf_counter()
        with ThreadPoolExecutor(max_workers=4) as ex:
            futs = [ex.submit(_download_worker, host, ctx, 3.5) for _ in range(4)]
            total_down = sum(f.result() for f in futs)
        dt_down = max(time.perf_counter() - t0, 0.1)
        down_mbps = (total_down * 8) / (dt_down * 1_000_000)
    except Exception as e:
        logger.warning(f"[SPEEDTEST] Échec mesure Download : {e}")

    up_mbps = 0.0
    try:
        chunk = os.urandom(4_000_000)
        t0 = time.perf_counter()
        with ThreadPoolExecutor(max_workers=4) as ex:
            futs = [ex.submit(_upload_worker, host, ctx, chunk, 4.0) for _ in range(4)]
            results = [f.result() for f in futs]
        dt_up = max(time.perf_counter() - t0, 0.1)
        total_up = sum(r[0] for r in results)
        if total_up == 0:
            raise RuntimeError("0 octet envoyé lors du test d'upload")
        up_mbps = (total_up * 8) / (dt_up * 1_000_000)
    except Exception as e:
        logger.error(f"[SPEEDTEST] Échec mesure Upload : {e}")
        return "FAIL", "Le test de débit montant (Upload) a été interrompu par le réseau."

    logger.info(
        f"[SPEEDTEST] Bilan : Ping médian={ping_median:.1f}ms | Gigue (RFC3550)={jitter_ms:.2f}ms | "
        f"Download={down_mbps:.1f}Mbps | Upload={up_mbps:.1f}Mbps"
    )

    if up_mbps < MIN_UPLOAD_MBPS:
        return "FAIL", f"Débit d'envoi insuffisant ({up_mbps:.1f} Mbps mesurés, {MIN_UPLOAD_MBPS:.0f} Mbps minimum recommandés)."
    if jitter_ms > MAX_JITTER_MS:
        return "WARN", f"Débit d'envoi suffisant ({up_mbps:.1f} Mbps), mais ligne instable (gigue de {jitter_ms:.1f} ms)."
    return "OK", f"Connexion rapide et stable : {up_mbps:.1f} Mbps en envoi | {down_mbps:.1f} Mbps en réception (Ping {ping_median:.0f} ms, gigue {jitter_ms:.1f} ms)."


# ================= NIVEAU 2 : TEST DE FLUX RÉEL & ENDURANCE (DÉTECTION COUPURE TARDIVE) =================

def find_ffmpeg_binary():
    candidates = [
        os.path.join(BASE_DIR, "bin", "ffmpeg.exe"),
        os.path.join(BASE_DIR, "ffmpeg.exe"),
        os.path.join(BASE_DIR, "_internal", "bin", "ffmpeg.exe"),
    ]
    for c in candidates:
        if os.path.isfile(c):
            return c
    from shutil import which
    return which("ffmpeg")


def run_level2_endurance_stream(target_url: str, stream_key: str, duration_sec: int, bitrate_kbps: int, progress_cb, stop_event: threading.Event):
    ffmpeg_path = find_ffmpeg_binary()
    safe_url = mask_sensitive_url(target_url, stream_key)

    if not ffmpeg_path:
        logger.error("[NIVEAU_2] ffmpeg.exe introuvable dans le dossier de l'application ou le PATH Windows.")
        return (
            "WARN",
            "Moteur vidéo 'ffmpeg.exe' introuvable : réinstallez l'application avec l'installateur complet."
        )

    parsed = urlparse(target_url)
    scheme = parsed.scheme.lower()
    out_fmt = "mpegts" if scheme == "srt" else "flv"

    cmd = [
        ffmpeg_path, "-hide_banner", "-loglevel", "info", "-stats_period", "1.0", "-re",
        "-f", "lavfi", "-i", "testsrc=size=1280x720:rate=25",
        "-f", "lavfi", "-i", "sine=frequency=440:sample_rate=44100",
        "-c:v", "libx264", "-preset", "ultrafast", "-tune", "zerolatency",
        "-pix_fmt", "yuv420p",
        "-b:v", f"{bitrate_kbps}k", "-maxrate", f"{bitrate_kbps}k", "-bufsize", f"{bitrate_kbps * 2}k",
        "-g", "50",
        "-c:a", "aac", "-b:a", "128k",
        "-t", str(duration_sec),
        "-f", out_fmt,
        target_url
    ]

    logger.info(
        f"[NIVEAU_2] Démarrage test d'endurance vidéo réel : Cible={safe_url} | "
        f"Durée={duration_sec}s | Bitrate={bitrate_kbps}kbps | FFmpeg={ffmpeg_path}"
    )

    creationflags = subprocess.CREATE_NO_WINDOW if sys.platform == "win32" else 0
    t_start = time.perf_counter()
    stderr_lines = []
    speed_values = []
    dropped_frames = 0

    try:
        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            creationflags=creationflags
        )

        buf = ""
        while True:
            if stop_event.is_set():
                proc.terminate()
                logger.warning("[NIVEAU_2] Test d'endurance interrompu manuellement par l'utilisateur.")
                return "WARN", "Test de flux interrompu par l'utilisateur."

            ch = proc.stderr.read(1)
            if not ch and proc.poll() is not None:
                break
            if ch in ("\r", "\n"):
                line = mask_sensitive_url(buf.strip(), stream_key)
                buf = ""
                if not line:
                    continue
                stderr_lines.append(line)

                m_speed = re.search(r"speed=\s*([0-9.]+)x", line)
                m_drop = re.search(r"drop=\s*(\d+)", line)
                elapsed = time.perf_counter() - t_start

                if m_speed:
                    spd = float(m_speed.group(1))
                    if elapsed > 3.0:
                        speed_values.append(spd)
                if m_drop:
                    dropped_frames = max(dropped_frames, int(m_drop.group(1)))

                progress_cb(min(elapsed, duration_sec), duration_sec, dropped_frames)
            else:
                buf += ch

        ret = proc.wait(timeout=5)
        elapsed_total = time.perf_counter() - t_start
        tail_log = "\n".join(stderr_lines[-15:])
        logger.debug(f"[NIVEAU_2] Fin processus FFmpeg (code={ret}, durée={elapsed_total:.1f}s) | Dernières lignes:\n{tail_log}")

        full_err_lower = "\n".join(stderr_lines).lower()

        if ret != 0:
            if elapsed_total >= 8.0 and any(err in full_err_lower for err in ("broken pipe", "connection reset", "i/o error", "timed out", "end of file")):
                logger.critical(
                    f"[NIVEAU_2] COUPURE EN COURS DE DIFFUSION après {elapsed_total:.1f}s sur {safe_url} ! "
                    "Cause probable : Quota de session Firewall / IPS / Inspection DPI tardive sur le port utilisé."
                )
                return (
                    "FAIL",
                    f"ALERTE COUPURE : le flux fonctionnait mais a été coupé par le réseau au bout de {elapsed_total:.0f} secondes ! (Pare-feu bloquant les flux longs)."
                )

            if any(k in full_err_lower for k in ("auth", "401", "403", "rejected", "invalid", "publish", "netstream.publish.badname")):
                logger.error(f"[NIVEAU_2] Rejet d'authentification/clé par le serveur ({safe_url}) après {elapsed_total:.1f}s.")
                return (
                    "FAIL",
                    "Le serveur vidéo a bien été joint mais a refusé la clé de stream (vérifiez la clé ou les identifiants saisis)."
                )

            logger.error(f"[NIVEAU_2] Échec FFmpeg code {ret} après {elapsed_total:.1f}s sur {safe_url}.")
            return "FAIL", f"Impossible de maintenir le flux vidéo vers le serveur (coupé après {elapsed_total:.0f} s)."

        min_speed = min(speed_values) if speed_values else 1.0
        logger.info(
            f"[NIVEAU_2] SUCCÈS TOTAL sur {duration_sec}s vers {safe_url} | "
            f"Vitesse min={min_speed:.2f}x | Images perdues={dropped_frames}"
        )

        if min_speed < 0.90 or dropped_frames > 25:
            return (
                "WARN",
                f"Le flux a tenu {duration_sec} s sans coupure, mais le réseau bride le débit ({dropped_frames} images perdues, vitesse {min_speed:.2f}x). Réduisez le bitrate vidéo."
            )

        return (
            "OK",
            f"Flux vidéo réel maintenu à 100 % pendant {duration_sec} secondes ({bitrate_kbps/1000:.1f} Mbps, 0 coupure) : réseau totalement validé !"
        )

    except Exception as e:
        logger.error(f"[NIVEAU_2] Exception pendant le test FFmpeg : {type(e).__name__}: {e}")
        return "FAIL", f"Erreur technique lors de l'envoi du flux vidéo de test ({e})."


# ================= INTERFACE GRAPHIQUE UTILISATEUR (100% NEUTRE & GÉNÉRIQUE) =================

class LiveCastProbeApp:
    def __init__(self, root):
        self.root = root
        self.root.title(f"{APP_NAME} — Diagnostic Réseau Pré-Live & Test d'Endurance v{APP_VERSION}")
        self.root.geometry("890x770")
        self.root.configure(padx=18, pady=14)
        self.stop_event = threading.Event()
        self.saved_cfg = load_local_config()

        tk.Label(root, text=f"{APP_NAME} — Vérification Réseau Pré-Live", font=("Segoe UI", 16, "bold")).pack(anchor="w")
        tk.Label(
            root,
            text="Niveau 1 : Vérifie les ports (1935/443/80), la sécurité du lieu et l'Upload  |  Niveau 2 : Envoie un vrai flux vidéo pour détecter les coupures tardives.",
            font=("Segoe UI", 9), fg="#555555"
        ).pack(anchor="w", pady=(0, 10))

        srv_box = tk.LabelFrame(
            root,
            text=" Serveur de diffusion personnalisé (Wowza, Nginx-RTMP, YouTube, Facebook, SRT...) ",
            font=("Segoe UI", 9, "bold"), padx=12, pady=8
        )
        srv_box.pack(fill="x", pady=(0, 10))

        row1 = tk.Frame(srv_box)
        row1.pack(fill="x", pady=(0, 6))

        tk.Label(row1, text="URL du serveur / application :", font=("Segoe UI", 9)).pack(side="left")
        self.base_url_var = tk.StringVar(value=self.saved_cfg.get("base_url", ""))
        self.entry_base = tk.Entry(row1, textvariable=self.base_url_var, font=("Consolas", 10))
        self.entry_base.pack(side="left", fill="x", expand=True, padx=(8, 8))

        self.remember_srv_var = tk.BooleanVar(value=True)
        tk.Checkbutton(
            row1, text="Mémoriser sur ce PC", variable=self.remember_srv_var, font=("Segoe UI", 8)
        ).pack(side="left")

        tk.Label(
            srv_box,
            text="Exemple : rtmps://mon-serveur.domaine.com:443/application/   ou   rtmps://a.rtmps.youtube.com:443/live2/   (laissez vide au Niveau 1 pour tester YouTube/Facebook/Twitch)",
            font=("Segoe UI", 8), fg="#64748B"
        ).pack(anchor="w", pady=(0, 6))

        row2 = tk.Frame(srv_box)
        row2.pack(fill="x", pady=2)

        tk.Label(row2, text="Clé de stream (Niveau 2 uniquement) :", font=("Segoe UI", 9, "bold")).pack(side="left")
        self.stream_key_var = tk.StringVar(value="")
        self.entry_key = tk.Entry(row2, textvariable=self.stream_key_var, font=("Consolas", 10), width=32, show="•")
        self.entry_key.pack(side="left", padx=(8, 6))

        self.show_key_var = tk.BooleanVar(value=False)
        tk.Checkbutton(
            row2, text="Afficher la clé", variable=self.show_key_var, font=("Segoe UI", 8),
            command=lambda: self.entry_key.configure(show="" if self.show_key_var.get() else "•")
        ).pack(side="left")

        tk.Label(row2, text="  (La clé n'est jamais enregistrée sur le disque et est masquée dans les logs)", font=("Segoe UI", 8), fg="#64748B").pack(side="left")

        param_row = tk.Frame(srv_box)
        param_row.pack(fill="x", pady=(8, 2))

        tk.Label(param_row, text="Durée du test vidéo (Niveau 2) :", font=("Segoe UI", 9)).pack(side="left")
        self.duration_map = {
            "15 secondes (validation rapide de la clé)": 15,
            "60 secondes (test de stabilité 1 min)": 60,
            "180 secondes (3 min — détecte les coupures pare-feu tardives)": 180,
        }
        self.duration_combo = ttk.Combobox(param_row, values=list(self.duration_map.keys()), state="readonly", width=50)
        dur_idx = self.saved_cfg.get("duration_idx", 2)
        self.duration_combo.current(dur_idx if 0 <= dur_idx < 3 else 2)
        self.duration_combo.pack(side="left", padx=(6, 14))

        tk.Label(param_row, text="Débit cible :", font=("Segoe UI", 9)).pack(side="left")
        self.bitrate_combo = ttk.Combobox(param_row, values=["2500 kbps (720p)", "4500 kbps (1080p)", "6000 kbps (1080p+)"], state="readonly", width=18)
        bit_idx = self.saved_cfg.get("bitrate_idx", 1)
        self.bitrate_combo.current(bit_idx if 0 <= bit_idx < 3 else 1)
        self.bitrate_combo.pack(side="left", padx=(6, 0))

        self.banner = tk.Label(
            root, text="Choisissez le test à lancer ci-dessous",
            font=("Segoe UI", 11, "bold"), bg="#E9ECEF", fg="#333333", pady=11, wraplength=830
        )
        self.banner.pack(fill="x", pady=(0, 8))

        self.progress = ttk.Progressbar(root, orient="horizontal", mode="determinate", maximum=100)
        self.progress.pack(fill="x", pady=(0, 8))

        self.output = scrolledtext.ScrolledText(root, font=("Segoe UI", 10), height=16, state="disabled", padx=10, pady=8)
        self.output.pack(fill="both", expand=True)
        self.output.tag_config("HEAD", font=("Segoe UI", 10, "bold"), foreground="#1E293B", spacing1=8, spacing3=3)
        self.output.tag_config("OK", foreground="#157347")
        self.output.tag_config("WARN", foreground="#B45309")
        self.output.tag_config("FAIL", foreground="#DC2626", font=("Segoe UI", 10, "bold"))
        self.output.tag_config("INFO", foreground="#475569")

        btn_bar = tk.Frame(root)
        btn_bar.pack(fill="x", pady=(12, 0))

        self.btn_lvl1 = tk.Button(
            btn_bar, text="1️⃣  Niveau 1 : Diagnostic Rapide (sans clé)",
            font=("Segoe UI", 10, "bold"), bg="#0D6EFD", fg="white", padx=14, pady=7, relief="flat",
            command=lambda: self.launch_tests(run_lvl1=True, run_lvl2=False)
        )
        self.btn_lvl1.pack(side="left")

        self.btn_both = tk.Button(
            btn_bar, text="🚀  Complet : Niveau 1 + Niveau 2 (Flux Réel)",
            font=("Segoe UI", 10, "bold"), bg="#198754", fg="white", padx=14, pady=7, relief="flat",
            command=lambda: self.launch_tests(run_lvl1=True, run_lvl2=True)
        )
        self.btn_both.pack(side="left", padx=(10, 0))

        self.btn_lvl2_only = tk.Button(
            btn_bar, text="2️⃣  Niveau 2 seul",
            font=("Segoe UI", 9), padx=10, pady=7,
            command=lambda: self.launch_tests(run_lvl1=False, run_lvl2=True)
        )
        self.btn_lvl2_only.pack(side="left", padx=(10, 0))

        self.btn_stop = tk.Button(
            btn_bar, text="⏹ Stop", font=("Segoe UI", 9), state="disabled", padx=10, pady=7,
            command=self.request_stop
        )
        self.btn_stop.pack(side="left", padx=(8, 0))

        tk.Button(
            btn_bar, text="📁 Logs DSI / IT", font=("Segoe UI", 9), padx=12, pady=7, command=self.open_logs
        ).pack(side="right")

    def build_level2_target(self):
        base = self.base_url_var.get().strip()
        key = self.stream_key_var.get().strip()
        if not base:
            return None, ""
        if "://" not in base:
            base = "rtmp://" + base
        parsed = urlparse(base)
        if parsed.scheme.lower() == "srt":
            full = f"{base.rstrip('/')}/{key}" if key and "streamid" not in base.lower() else base
            return full, key
        if key:
            return f"{base.rstrip('/')}/{key}", key
        parts = [p for p in parsed.path.split("/") if p]
        if len(parts) >= 2:
            return base, parts[-1]
        return None, ""

    def ui_write(self, text, tag=None):
        def _w():
            self.output.configure(state="normal")
            self.output.insert("end", text + "\n", tag)
            self.output.see("end")
            self.output.configure(state="disabled")
        self.root.after(0, _w)

    def set_progress(self, val):
        self.root.after(0, lambda: self.progress.configure(value=val))

    def set_banner(self, text, bg, fg):
        self.root.after(0, lambda: self.banner.configure(text=text, bg=bg, fg=fg))

    def open_logs(self):
        if sys.platform == "win32":
            os.startfile(LOG_DIR)
        else:
            messagebox.showinfo("Dossier Logs", f"Logs enregistrés dans :\n{LOG_DIR}")

    def request_stop(self):
        self.stop_event.set()

    def set_buttons_running(self, running: bool):
        state_main = "disabled" if running else "normal"
        state_stop = "normal" if running else "disabled"
        self.btn_lvl1.configure(state=state_main)
        self.btn_both.configure(state=state_main)
        self.btn_lvl2_only.configure(state=state_main)
        self.btn_stop.configure(state=state_stop)

    def launch_tests(self, run_lvl1: bool, run_lvl2: bool):
        target_url, stream_key = (None, "")
        if run_lvl2:
            target_url, stream_key = self.build_level2_target()
            if not target_url:
                messagebox.showwarning(
                    "Adresse et clé requises",
                    "Pour lancer le Niveau 2 (test de flux vidéo réel), veuillez renseigner l'URL de votre serveur (ex: rtmps://serveur/application/) ainsi que votre clé de stream."
                )
                return

        if self.remember_srv_var.get():
            save_local_config(self.base_url_var.get(), self.bitrate_combo.current(), self.duration_combo.current())
        else:
            save_local_config("", self.bitrate_combo.current(), self.duration_combo.current())

        custom_srv_info = parse_base_server_info(self.base_url_var.get())

        self.stop_event.clear()
        self.set_buttons_running(True)
        self.output.configure(state="normal")
        self.output.delete("1.0", "end")
        self.output.configure(state="disabled")
        self.set_progress(0)
        self.set_banner("Vérification en cours, veuillez patienter...", "#FFF3CD", "#664D03")

        dur_sec = self.duration_map[self.duration_combo.get()]
        bitrate_kbps = int(self.bitrate_combo.get().split()[0])

        threading.Thread(
            target=self.worker_pipeline,
            args=(run_lvl1, run_lvl2, custom_srv_info, target_url, stream_key, dur_sec, bitrate_kbps),
            daemon=True
        ).start()

    def record(self, status, msg, blockers, warnings):
        sym = {"OK": "✔", "WARN": "⚠", "FAIL": "✖"}.get(status, "•")
        self.ui_write(f"  {sym}  {msg}", status)
        if status == "FAIL":
            blockers.append(msg)
        elif status == "WARN":
            warnings.append(msg)

    def worker_pipeline(self, run_lvl1, run_lvl2, custom_srv_info, target_url, stream_key, dur_sec, bitrate_kbps):
        logger.info("=" * 72)
        logger.info(f"DÉMARRAGE DIAGNOSTIC {APP_NAME} v{APP_VERSION} (Niveau1={run_lvl1}, Niveau2={run_lvl2})")
        blockers, warnings = [], []

        if run_lvl1 and not self.stop_event.is_set():
            self.ui_write("NIVEAU 1 — VÉRIFICATION DE L'ACCÈS INTERNET & SÉCURITÉ DU LIEU", "HEAD")
            st, msg = test_captive_portal()
            self.record(st, msg, blockers, warnings)
            time.sleep(POLITE_DELAY_SEC)

            ssl_host = custom_srv_info["host"] if (custom_srv_info and custom_srv_info["scheme"] == "rtmps") else "a.rtmps.youtube.com"
            st, msg = test_ssl_inspection(ssl_host, 443)
            self.record(st, msg, blockers, warnings)
            self.set_progress(15)
            time.sleep(POLITE_DELAY_SEC)

            targets_to_check = list(PUBLIC_TARGETS)
            if custom_srv_info and custom_srv_info["scheme"] in ("rtmp", "rtmps"):
                h = custom_srv_info["host"]
                app = custom_srv_info["app"]
                targets_to_check.insert(0, {
                    "name": f"Serveur personnalisé ({h} - RTMPS 443)",
                    "host": h, "port": 443, "proto": "rtmps", "app": app
                })
                targets_to_check.insert(0, {
                    "name": f"Serveur personnalisé ({h} - RTMP 1935)",
                    "host": h, "port": 1935, "proto": "rtmp", "app": app
                })

            self.ui_write("NIVEAU 1 — OUVERTURE DES PORTS VIDÉO (RTMP 1935 & RTMPS 443)", "HEAD")
            for idx, t in enumerate(targets_to_check):
                if self.stop_event.is_set():
                    break
                st, msg = test_rtmp_handshake_and_connect(t["name"], t["host"], t["port"], t["proto"] == "rtmps", t["app"])
                self.record(st, msg, blockers, warnings)
                self.set_progress(15 + ((idx + 1) / len(targets_to_check)) * 30)
                time.sleep(POLITE_DELAY_SEC)

            if not self.stop_event.is_set():
                self.ui_write("NIVEAU 1 — COMPATIBILITÉ SRT & VITESSE D'ENVOI (UPLOAD)", "HEAD")
                st, msg = test_srt_capability_stun()
                self.record(st, msg, blockers, warnings)
                self.set_progress(55)
                time.sleep(POLITE_DELAY_SEC)

                st, msg = test_http_speed_and_jitter()
                self.record(st, msg, blockers, warnings)
                self.set_progress(70 if run_lvl2 else 100)

        if run_lvl2 and not self.stop_event.is_set():
            safe_disp = mask_sensitive_url(target_url, stream_key)
            self.ui_write(f"NIVEAU 2 — TEST D'ENDURANCE VIDÉO RÉEL ({dur_sec} SECONDES)", "HEAD")
            self.ui_write(
                f"  •  Envoi continu d'une mire HD ({bitrate_kbps/1000:.1f} Mbps) vers {safe_disp} pour vérifier que le réseau ne coupe pas le direct...",
                "INFO"
            )

            base_p = 70.0 if run_lvl1 else 0.0
            span_p = 30.0 if run_lvl1 else 100.0

            def on_ffmpeg_progress(elapsed, total, drops):
                pct = base_p + (elapsed / max(total, 1)) * span_p
                self.set_progress(pct)
                self.set_banner(
                    f"Niveau 2 en cours : flux vidéo maintenu depuis {int(elapsed)} s / {total} s (images perdues : {drops})...",
                    "#CFE2FF", "#084298"
                )

            st, msg = run_level2_endurance_stream(target_url, stream_key, dur_sec, bitrate_kbps, on_ffmpeg_progress, self.stop_event)
            self.record(st, msg, blockers, warnings)
            self.set_progress(100)

        logger.info(f"FIN SESSION | Blocages={len(blockers)} | Avertissements={len(warnings)}")
        self.root.after(0, self.finish_session, blockers, warnings)

    def finish_session(self, blockers, warnings):
        self.set_buttons_running(False)
        if self.stop_event.is_set():
            self.set_banner("⏹ Diagnostic interrompu.", "#E9ECEF", "#333333")
        elif not blockers and not warnings:
            self.set_banner(
                "✅ TOUT EST VALIDÉ — Le réseau supporte parfaitement la diffusion Live sans coupure.",
                "#D1E7DD", "#0F5132"
            )
        elif blockers:
            self.set_banner(
                f"⛔ PROBLÈME BLOQUANT DÉTECTÉ ({len(blockers)}) — Consultez les lignes rouges et remettez le fichier log (bouton 'Logs DSI / IT') à l'informaticien du lieu.",
                "#F8D7DA", "#842029"
            )
        else:
            self.set_banner(
                f"⚠️ DIFFUSION POSSIBLE SOUS RÉSERVE ({len(warnings)} avertissement(s)) — Vérifiez les lignes orange ci-dessous.",
                "#FFF3CD", "#664D03"
            )


if __name__ == "__main__":
    root = tk.Tk()
    app = LiveCastProbeApp(root)
    root.mainloop()
