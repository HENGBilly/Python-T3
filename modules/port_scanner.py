import os
import socket
import ipaddress
import threading
import time
import random

from config import DEFAULT_TIMEOUT_PORT, DEFAULT_THREADS_PORTS
from modules.logger import creer_journal, journaliser_ligne, cloturer_journal

# Les 4 états possibles d'un port (Annexe T3)
ETAT_OUVERT = "Ouvert en écoute"
ETAT_FERME = "Fermé"
ETAT_FILTRE = "Filtré (ACL/Firewall)"
ETAT_INDETERMINE = "Non filtré accessible mais sans connaître son état (ouvert/fermé)"


def detecter_famille_ip(cible):
    """
    Vérifie si la cible est une adresse IPv4/IPv6 valide ou résout un nom d'hôte.
    Retourne le tuple (ip_resolue, famille_socket).
    """
    cible = cible.strip()
    try:
        ip_obj = ipaddress.ip_address(cible.split("%")[0])
        if ip_obj.version == 6:
            return (cible, socket.AF_INET6)
        return (str(ip_obj), socket.AF_INET)
    except ValueError:
        infos = socket.getaddrinfo(cible, None)
        famille = infos[0][0]
        ip_resolue = infos[0][4][0]
        return (ip_resolue, famille)


def tester_port(ip, port, famille, proto="TCP", timeout=DEFAULT_TIMEOUT_PORT):
    """
    Teste un port unique en TCP ou UDP (IPv4 ou IPv6) et retourne l'un des 4 états.
    """
    if port < 0 or port > 65535:
        raise ValueError("Le numéro de port doit être compris entre 0 et 65535.")

    proto = proto.upper()

    if proto == "TCP":
        sock = socket.socket(famille, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        try:
            resultat = sock.connect_ex((ip, port))
            if resultat == 0:
                return ETAT_OUVERT
            return ETAT_FERME
        except socket.timeout:
            return ETAT_FILTRE
        except OSError:
            return ETAT_FILTRE
        finally:
            sock.close()

    elif proto == "UDP":
        sock = socket.socket(famille, socket.SOCK_DGRAM)
        sock.settimeout(timeout)
        try:
            sock.sendto(b"", (ip, port))
            sock.recvfrom(1024)
            return ETAT_OUVERT
        except socket.timeout:
            return ETAT_INDETERMINE
        except ConnectionResetError:
            return ETAT_FERME
        except OSError:
            return ETAT_FILTRE
        finally:
            sock.close()

    else:
        raise ValueError("Protocole invalide : choisir TCP ou UDP.")


class WorkerScanPort(threading.Thread):
    """Thread ouvrier chargé de scanner une sous-liste de ports."""

    def __init__(self, ip, liste_ports, famille, proto, resultats, verrou, timeout=DEFAULT_TIMEOUT_PORT):
        threading.Thread.__init__(self)
        self.ip = ip
        self.liste_ports = liste_ports
        self.famille = famille
        self.proto = proto
        self.resultats = resultats
        self.verrou = verrou
        self.timeout = timeout

    def run(self):
        for port in self.liste_ports:
            etat = tester_port(self.ip, port, self.famille, self.proto, self.timeout)
            with self.verrou:
                self.resultats[port] = etat


def scanner_port_unique(cible, port, proto="TCP", timeout=DEFAULT_TIMEOUT_PORT):
    """1. Scanner un port spécifique, mesurer le temps et journaliser dans LOGS_DIR."""
    debut_chrono = time.time()
    chemin_log = creer_journal("scan_port_unique", f"{cible}:{port} ({proto})")
    nom_log = os.path.basename(chemin_log)

    try:
        ip, famille = detecter_famille_ip(cible)
        etat = tester_port(ip, port, famille, proto, timeout)
        duree = round(time.time() - debut_chrono, 4)

        journaliser_ligne(chemin_log, f"Cible résolue : {cible} ({ip}) | Protocole : {proto}")
        journaliser_ligne(chemin_log, f"Port {port} : {etat}")
        cloturer_journal(chemin_log, duree, f"Port {port} -> {etat}")

        return {"port": port, "etat": etat, "duree": duree, "log": nom_log}

    except (ValueError, socket.gaierror) as err:
        duree = round(time.time() - debut_chrono, 4)
        journaliser_ligne(chemin_log, f"[ERREUR] Échec sur {cible}:{port} -> {err}")
        cloturer_journal(chemin_log, duree, "Échec du scan port unique")
        raise


def scanner_plage_ports(
    cible,
    port_debut,
    port_fin,
    nb_threads=DEFAULT_THREADS_PORTS,
    proto="TCP",
    mode="incrementiel",
    timeout=DEFAULT_TIMEOUT_PORT,
    chemin_log=None
):
    """
    2. Scanner une plage de ports (mode 'incrementiel' ou 'aleatoire', séquentiel ou multithread).
    Utilise centralement modules/logger.py (LOGS_DIR).
    """
    if port_debut < 0 or port_fin > 65535 or port_debut > port_fin:
        raise ValueError("Plage de ports invalide (attendu : 0 <= debut <= fin <= 65535).")

    log_interne = False
    if chemin_log is None:
        chemin_log = creer_journal("scan_plage_ports", f"{cible} [{port_debut}-{port_fin}] ({proto})")
        log_interne = True

    nom_log = os.path.basename(chemin_log)
    debut_chrono = time.time()
    ip, famille = detecter_famille_ip(cible)

    ports = list(range(port_debut, port_fin + 1))
    if mode == "aleatoire":
        random.shuffle(ports)

    resultats = {}
    verrou = threading.Lock()

    if nb_threads <= 1:
        for port in ports:
            resultats[port] = tester_port(ip, port, famille, proto, timeout)
    else:
        threads = []
        taille_lot = max(1, len(ports) // nb_threads)
        for i in range(0, len(ports), taille_lot):
            lot = ports[i:i + taille_lot]
            t = WorkerScanPort(ip, lot, famille, proto, resultats, verrou, timeout)
            threads.append(t)
            t.start()

        for t in threads:
            t.join()

    duree = round(time.time() - debut_chrono, 4)
    ports_ouverts = [p for p, etat in sorted(resultats.items()) if etat == ETAT_OUVERT]

    # Journalisation horodatée via logger.py
    journaliser_ligne(
        chemin_log,
        f"Cible : {cible} ({ip}) | Plage : [{port_debut}-{port_fin}] | Mode : {mode} | "
        f"Protocole : {proto} | Threads : {nb_threads}"
    )
    for port in sorted(resultats.keys()):
        if resultats[port] != ETAT_FERME:
            journaliser_ligne(chemin_log, f"Port {port} : {resultats[port]}")

    resume = f"{len(ports_ouverts)} port(s) ouvert(s) détecté(s) : {ports_ouverts}"
    if log_interne:
        cloturer_journal(chemin_log, duree, resume)
    else:
        journaliser_ligne(chemin_log, f"Bilan intermédiaire ({nb_threads} thread(s)) : {resume} en {duree}s")

    return {"resultats": resultats, "ports_ouverts": ports_ouverts, "duree": duree, "log": nom_log}


def scanner_tous_les_ports(cible, nb_threads=100, proto="TCP", mode="incrementiel", timeout=0.3):
    """3. Scanner tous les ports (1 à 65535) simultanément."""
    return scanner_plage_ports(cible, 1, 65535, nb_threads=nb_threads, proto=proto, mode=mode, timeout=timeout)


def comparer_performances(cible, port_debut, port_fin, nb_threads=DEFAULT_THREADS_PORTS, proto="TCP", timeout=0.3):
    """4. Compare le temps d'exécution sans thread (1) vs avec threads (N) dans un log unique."""
    chemin_log = creer_journal("benchmark_ports", f"{cible} [{port_debut}-{port_fin}] ({proto})")
    nom_log = os.path.basename(chemin_log)

    journaliser_ligne(chemin_log, "--- [1/2] Exécution SÉQUENTIELLE (1 thread) ---")
    res_seq = scanner_plage_ports(
        cible, port_debut, port_fin, nb_threads=1, proto=proto, timeout=timeout, chemin_log=chemin_log
    )

    journaliser_ligne(chemin_log, f"\n--- [2/2] Exécution MULTITHREADÉE ({nb_threads} threads) ---")
    res_mt = scanner_plage_ports(
        cible, port_debut, port_fin, nb_threads=nb_threads, proto=proto, timeout=timeout, chemin_log=chemin_log
    )

    gain = round(res_seq["duree"] - res_mt["duree"], 4)
    resume = (
        f"Sans thread : {res_seq['duree']}s | Avec {nb_threads} threads : {res_mt['duree']}s | "
        f"Gain : {gain}s"
    )
    cloturer_journal(chemin_log, round(res_seq["duree"] + res_mt["duree"], 4), resume)

    return {
        "temps_sans_thread": res_seq["duree"],
        "temps_avec_threads": res_mt["duree"],
        "gain_secondes": gain,
        "ports_ouverts": res_mt["ports_ouverts"],
        "log": nom_log
    }

if __name__ == "__main__":
    print("--- Test unitaire du Module A (Scan de ports) ---")
    print("1. Test port unique 80 sur 127.0.0.1 :", scanner_port_unique("127.0.0.1", 80))
    print("2. Test IPv6 sur ::1 (port 80) :", scanner_port_unique("::1", 80))
    print("3. Comparatif sans thread vs 10 threads (ports 130 à 139) :")
    print(comparer_performances("127.0.0.1", 130, 139, nb_threads=10))