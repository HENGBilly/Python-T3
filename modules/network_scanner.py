import socket
import ipaddress
import threading
import time
import subprocess
import platform
from modules.logger import creer_journal, journaliser_ligne, cloturer_journal


# ==============================================================================
# 1 & 2. RÉSOLUTION DNS DIRECTE ET INVERSE (IPv4 & IPv6)
# ==============================================================================

def resolution_dns(nom_machine, chemin_log=None):
    """
    Point 2 : Scanner un nom de machine spécifique (DNS).
    Évolution double pile (IPv4 + IPv6) de la fonction ID_Host() vue en cours.
    """
    log_interne = False
    if chemin_log is None:
        chemin_log = creer_journal("scan_dns", nom_machine)
        log_interne = True

    start = time.time()
    resultats = {"nom": nom_machine, "ipv4": [], "ipv6": [], "duree": 0.0}

    try:
        # getaddrinfo résout à la fois IPv4 (AF_INET) et IPv6 (AF_INET6)
        infos = socket.getaddrinfo(nom_machine, None)
        for info in infos:
            famille = info[0]
            ip = info[4][0]
            if famille == socket.AF_INET and ip not in resultats["ipv4"]:
                resultats["ipv4"].append(ip)
            elif famille == socket.AF_INET6 and ip not in resultats["ipv6"]:
                resultats["ipv6"].append(ip)

        msg = f"[DNS] {nom_machine} -> IPv4: {resultats['ipv4']} | IPv6: {resultats['ipv6']}"
        print(msg)
        journaliser_ligne(chemin_log, msg)

    except socket.gaierror:
        msg = f"[DNS] Erreur : Nom de machine ou URL inexistant ({nom_machine})"
        print(msg)
        journaliser_ligne(chemin_log, msg)
    except Exception as e:
        msg = f"[DNS] Erreur inattendue pour {nom_machine} : {e}"
        print(msg)
        journaliser_ligne(chemin_log, msg)

    end = time.time()
    resultats["duree"] = end - start

    if log_interne:
        cloturer_journal(chemin_log, resultats["duree"], f"Résolution DNS de {nom_machine}")

    return resultats


def reverse_dns(adresse_ip, chemin_log=None):
    """
    Résolution inverse (IP -> Nom de machine) compatible IPv4 et IPv6.
    """
    try:
        # Nettoyage éventuel de l'identifiant de zone IPv6 (ex: fe80::1%eth0)
        ip_propre = str(adresse_ip).split("%")[0]
        nom = socket.gethostbyaddr(ip_propre)[0]
        if chemin_log:
            journaliser_ligne(chemin_log, f"[Reverse DNS] {adresse_ip} -> {nom}")
        return nom
    except (socket.herror, socket.gaierror, socket.error):
        return "Non résolu"


# ==============================================================================
# SONDE D'ACCESSIBILITÉ D'UN HÔTE (IPv4 / IPv6)
# ==============================================================================

def _ping_systeme(ip_str, version_ip):
    """Envoie un ping rapide (1 paquet) adapté à Windows ou Linux/macOS."""
    systeme = platform.system().lower()
    if systeme == "windows":
        cmd = ["ping", "-n", "1", "-w", "400", ip_str]
    else:
        binaire = "ping6" if version_ip == 6 and platform.system() == "Darwin" else "ping"
        option_v6 = ["-6"] if version_ip == 6 and binaire == "ping" else []
        cmd = [binaire] + option_v6 + ["-c", "1", "-W", "1", ip_str]

    try:
        res = subprocess.run(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return res.returncode == 0
    except Exception:
        return False


def _sonde_tcp_rapide(ip_str, famille, timeout=0.35):
    """Tente une connexion rapide sur des ports courants si l'ICMP (ping) est bloqué."""
    ports_test = [80, 443, 22, 445, 135]
    for port in ports_test:
        sock = socket.socket(famille, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        try:
            # connect_ex renvoie 0 si ouvert, ou un code erreur si fermé mais machine active
            code = sock.connect_ex((ip_str, port))
            if code == 0:
                return True
        except socket.error:
            pass
        finally:
            sock.close()
    return False


def sonder_hote(adresse_ip, chemin_log=None):
    """
    Point 1 : Scanner une IP spécifique (IPv4 ou IPv6).
    Vérifie si la machine répond et effectue son Reverse DNS.
    """
    log_interne = False
    if chemin_log is None:
        chemin_log = creer_journal("scan_ip_unique", str(adresse_ip))
        log_interne = True

    start = time.time()
    ip_str = str(adresse_ip)
    resultat = {"ip": ip_str, "actif": False, "hostname": "Non résolu", "duree": 0.0}

    try:
        ip_obj = ipaddress.ip_address(ip_str.split("%")[0])
        famille = socket.AF_INET6 if ip_obj.version == 6 else socket.AF_INET

        # 1. Test ICMP (Ping) puis repli sur sonde TCP si ICMP filtré
        est_actif = _ping_systeme(ip_str, ip_obj.version)
        if not est_actif:
            est_actif = _sonde_tcp_rapide(ip_str, famille)

        resultat["actif"] = est_actif
        if est_actif:
            resultat["hostname"] = reverse_dns(ip_str)
            msg = f"[ACTIF] IP : {ip_str} | Machine : {resultat['hostname']}"
            print(msg)
            journaliser_ligne(chemin_log, msg)
        elif log_interne:
            msg = f"[INACTIF] IP : {ip_str} ne répond pas."
            print(msg)
            journaliser_ligne(chemin_log, msg)

    except ValueError:
        msg = f"[ERREUR] Adresse IP invalide : {ip_str}"
        print(msg)
        journaliser_ligne(chemin_log, msg)

    end = time.time()
    resultat["duree"] = end - start

    if log_interne:
        cloturer_journal(chemin_log, resultat["duree"], f"Scan IP unique {ip_str}")

    return resultat


# ==============================================================================
# PARALLÉLISATION PAR POOL DE THREADS (Inspiré du cours Threading + Lock)
# ==============================================================================

def _executer_scan_liste_ips(liste_ips, nb_threads=30, chemin_log=None):
    """Distribue une liste d'adresses IP entre N threads et agrège les hôtes actifs."""
    hotes_actifs = []
    verrou_resultats = threading.Lock()
    index_partage = [0]
    total = len(liste_ips)

    def worker():
        while True:
            with verrou_resultats:
                if index_partage[0] >= total:
                    break
                ip_courante = liste_ips[index_partage[0]]
                index_partage[0] += 1

            info = sonder_hote(ip_courante, chemin_log=chemin_log)
            if info["actif"]:
                with verrou_resultats:
                    hotes_actifs.append(info)

    nb_workers = max(1, min(nb_threads, total))
    threads = []
    for _ in range(nb_workers):
        t = threading.Thread(target=worker)
        threads.append(t)
        t.start()

    for t in threads:
        t.join()

    return hotes_actifs


# ==============================================================================
# 3. SCANNER UNE PLAGE D'ADRESSES (REVERSE DNS)
# ==============================================================================

def scanner_plage_ip(ip_debut, ip_fin, nb_threads=30, chemin_log=None):
    """
    Point 3 : Scanner une plage d'adresses (ex: 192.168.1.1 à 192.168.1.50)
    avec résolution Reverse DNS sur chaque hôte détecté.
    """
    log_interne = False
    if chemin_log is None:
        chemin_log = creer_journal("scan_plage_ip", f"{ip_debut} -> {ip_fin}")
        log_interne = True

    start = time.time()
    try:
        debut_obj = ipaddress.ip_address(ip_debut)
        fin_obj = ipaddress.ip_address(ip_fin)

        if debut_obj.version != fin_obj.version:
            raise ValueError("Les deux adresses doivent être de la même version (IPv4 ou IPv6).")
        if int(debut_obj) > int(fin_obj):
            raise ValueError("L'adresse de début doit être inférieure ou égale à l'adresse de fin.")

        nb_ips = int(fin_obj) - int(debut_obj) + 1
        if nb_ips > 65536:
            raise ValueError(f"Plage trop vaste ({nb_ips} adresses). Limitez à 65 536 adresses max.")

        liste_ips = [str(ipaddress.ip_address(int(debut_obj) + i)) for i in range(nb_ips)]
        print(f"Scan de la plage {ip_debut} -> {ip_fin} ({nb_ips} adresses, {nb_threads} threads)...")

        hotes_actifs = _executer_scan_liste_ips(liste_ips, nb_threads=nb_threads, chemin_log=chemin_log)

    except ValueError as e:
        print(f"[ERREUR PLAGE] {e}")
        journaliser_ligne(chemin_log, f"[ERREUR PLAGE] {e}")
        hotes_actifs = []

    duree = time.time() - start
    if log_interne:
        cloturer_journal(chemin_log, duree, f"{len(hotes_actifs)} hôte(s) actif(s) détecté(s)")

    return {"hotes_actifs": hotes_actifs, "duree": duree}


# ==============================================================================
# 4. SCANNER TOUT UN RÉSEAU / SOUS-RÉSEAU / MULTI-VLANS (IPv4 & IPv6)
# ==============================================================================

def scanner_reseau_cidr(cidr, nb_threads=40, chemin_log=None):
    """
    Point 4a : Scanner un sous-réseau ou VLAN complet au format CIDR
    (ex: '192.168.1.0/24' ou 'fe80::/120').
    """
    log_interne = False
    if chemin_log is None:
        chemin_log = creer_journal("scan_reseau_cidr", cidr)
        log_interne = True

    start = time.time()
    try:
        reseau = ipaddress.ip_network(cidr, strict=False)

        # Garde-fou IPv6 (un /64 contient 2^64 adresses)
        if reseau.version == 6 and reseau.num_addresses > 65536:
            raise ValueError(
                f"Préfixe IPv6 /{reseau.prefixlen} trop grand ({reseau.num_addresses} adresses). "
                "Utilisez un préfixe >= /112 (ex: 2001:db8::/120)."
            )

        hotes = [str(ip) for ip in reseau.hosts()]
        if not hotes:  # Cas d'un /32 ou /128
            hotes = [str(reseau.network_address)]

        info_res = (
            f"Réseau : {reseau} (IPv{reseau.version}) | "
            f"Broadcast : {getattr(reseau, 'broadcast_address', 'N/A (IPv6)')} | "
            f"Hôtes à scanner : {len(hotes)}"
        )
        print(info_res)
        journaliser_ligne(chemin_log, info_res)

        hotes_actifs = _executer_scan_liste_ips(hotes, nb_threads=nb_threads, chemin_log=chemin_log)

    except ValueError as e:
        print(f"[ERREUR RÉSEAU] {e}")
        journaliser_ligne(chemin_log, f"[ERREUR RÉSEAU] {e}")
        hotes_actifs = []
        hotes = []

    duree = time.time() - start
    if log_interne:
        cloturer_journal(chemin_log, duree, f"{len(hotes_actifs)}/{len(hotes)} hôtes actifs sur {cidr}")

    return {"cidr": cidr, "actifs": hotes_actifs, "total": len(hotes), "duree": duree}


def scanner_multi_vlans(liste_vlans, nb_threads=40):
    """
    Point 4b : Scanner tout le réseau multi-sites / multi-VLANs de l'American Hospital
    (ex: ['192.168.10.0/24', '192.168.20.0/24', '192.168.30.0/24']).
    """
    chemin_log = creer_journal("scan_multi_vlans", ", ".join(liste_vlans))
    start_global = time.time()
    bilan_sites = {}

    for vlan in liste_vlans:
        print(f"\n--- Analyse du sous-réseau / VLAN : {vlan} ---")
        journaliser_ligne(chemin_log, f"\n--- Sous-réseau / VLAN : {vlan} ---")
        res = scanner_reseau_cidr(vlan, nb_threads=nb_threads, chemin_log=chemin_log)
        bilan_sites[vlan] = res

    duree_totale = time.time() - start_global
    total_actifs = sum(len(v["actifs"]) for v in bilan_sites.values())
    cloturer_journal(
        chemin_log,
        duree_totale,
        f"Scan complet de {len(liste_vlans)} VLAN(s) — {total_actifs} hôte(s) actif(s) au total"
    )
    return {"bilan_sites": bilan_sites, "duree_totale": duree_totale}


# ==============================================================================
# 5. COMPARAISON DES PERFORMANCES (SANS THREAD VS AVEC THREADS)
# ==============================================================================

def comparer_performances_reseau(cidr_ou_plage, nb_threads=40):
    """
    Point 5 : Mesure et compare le temps d'exécution entre la version séquentielle
    (1 thread) et la version parallélisée (N threads).
    """
    chemin_log = creer_journal("benchmark_reseau", str(cidr_ou_plage))
    print(f"\n=== BENCHMARK SCAN RÉSEAU SUR {cidr_ou_plage} ===")

    # 1. Exécution séquentielle (sans thread supplémentaire -> 1 worker)
    print("[1/2] Exécution en mode séquentiel (1 thread)...")
    journaliser_ligne(chemin_log, "--- Début test SÉQUENTIEL (1 thread) ---")
    if isinstance(cidr_ou_plage, tuple):
        res_seq = scanner_plage_ip(cidr_ou_plage[0], cidr_ou_plage[1], nb_threads=1, chemin_log=chemin_log)
    else:
        res_seq = scanner_reseau_cidr(cidr_ou_plage, nb_threads=1, chemin_log=chemin_log)
    temps_seq = res_seq["duree"]

    # 2. Exécution multithreadée (avec N threads)
    print(f"[2/2] Exécution en mode multithreadé ({nb_threads} threads)...")
    journaliser_ligne(chemin_log, f"--- Début test MULTITHREADÉ ({nb_threads} threads) ---")
    if isinstance(cidr_ou_plage, tuple):
        res_mt = scanner_plage_ip(cidr_ou_plage[0], cidr_ou_plage[1], nb_threads=nb_threads, chemin_log=chemin_log)
    else:
        res_mt = scanner_reseau_cidr(cidr_ou_plage, nb_threads=nb_threads, chemin_log=chemin_log)
    temps_mt = res_mt["duree"]

    gain = temps_seq / temps_mt if temps_mt > 0 else 0
    resume = (
        f"Temps séquentiel : {temps_seq:.2f}s | "
        f"Temps multithread ({nb_threads} threads) : {temps_mt:.2f}s | "
        f"Accélération : x{gain:.2f}"
    )
    print("\n" + resume)
    cloturer_journal(chemin_log, temps_seq + temps_mt, resume)

    return {"temps_seq": temps_seq, "temps_mt": temps_mt, "gain": gain}