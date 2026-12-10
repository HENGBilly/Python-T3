import socket
import ipaddress
import threading
import time
from datetime import datetime
import random
import os

# Les 4 états possibles d'un port
ETAT_OUVERT = "Ouvert en écoute"
ETAT_FERME = "Fermé"
ETAT_FILTRE = "Filtré (ACL/Firewall)"
ETAT_INDETERMINE = "Non filtré accessible mais sans connaître son état (ouvert/fermé)"


def horodater():
    """Retourne la date et l'heure actuelles formatées."""
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def ecrire_log(nom_fichier, ligne, verrou=None):
    """Écrit une ligne dans le fichier log de façon sécurisée (avec verrou si multithread)."""
    if not os.path.exists("logs"):
        os.makedirs("logs")
    chemin = os.path.join("logs", nom_fichier)
    if verrou is not None:
        with verrou:
            with open(chemin, "a", encoding="utf-8") as f:
                f.write(ligne + "\n")
    else:
        with open(chemin, "a", encoding="utf-8") as f:
            f.write(ligne + "\n")


def detecter_famille_ip(cible):
    """
    Vérifie si la cible est une adresse IPv4/IPv6 valide ou résout un nom d'hôte.
    Retourne le tuple (ip_resolue, famille_socket).
    """
    cible = cible.strip()
    try:
        ip_obj = ipaddress.ip_address(cible)
        if ip_obj.version == 6:
            return (str(ip_obj), socket.AF_INET6)
        else:
            return (str(ip_obj), socket.AF_INET)
    except ValueError:
        # Si ce n'est pas une IP directe, on résout le nom d'hôte (IPv4 ou IPv6)
        infos = socket.getaddrinfo(cible, None)
        famille = infos[0][0]
        ip_resolue = infos[0][4][0]
        return (ip_resolue, famille)


def tester_port(ip, port, famille, proto="TCP", timeout=0.5):
    """
    Teste un port unique en TCP ou UDP (IPv4 ou IPv6) et retourne son état.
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
            else:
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

    def __init__(self, ip, liste_ports, famille, proto, resultats, verrou, timeout=0.5):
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


def scanner_port_unique(cible, port, proto="TCP", timeout=0.5):
    """1. Scanner un port spécifique, mesurer le temps et enregistrer dans le log."""
    debut_chrono = time.time()
    nom_log = "scan_port_unique_" + datetime.now().strftime("%Y%m%d_%H%M%S") + ".log"

    try:
        ip, famille = detecter_famille_ip(cible)
        etat = tester_port(ip, port, famille, proto, timeout)
        duree = round(time.time() - debut_chrono, 4)

        ecrire_log(nom_log, f"[{horodater()}] Scan port unique - Cible : {cible} ({ip}) | Proto : {proto}")
        ecrire_log(nom_log, f"Port {port} : {etat}")
        ecrire_log(nom_log, f"Temps d'exécution : {duree} secondes")

        return {"port": port, "etat": etat, "duree": duree, "log": nom_log}

    except (ValueError, socket.gaierror) as err:
        ecrire_log(nom_log, f"[{horodater()}] Erreur sur {cible}:{port} -> {err}")
        raise


def scanner_plage_ports(cible, port_debut, port_fin, nb_threads=10, proto="TCP", mode="incrementiel", timeout=0.5):
    """
    2. Scanner une plage de ports (mode 'incrementiel' ou 'aleatoire', avec ou sans threads).
    Si nb_threads == 1 : exécution séquentielle (sans thread).
    Si nb_threads > 1  : exécution parallélisée avec WorkerScanPort.
    """
    if port_debut < 0 or port_fin > 65535 or port_debut > port_fin:
        raise ValueError("Plage de ports invalide (attendu : 0 <= debut <= fin <= 65535).")

    debut_chrono = time.time()
    ip, famille = detecter_famille_ip(cible)

    ports = list(range(port_debut, port_fin + 1))
    if mode == "aleatoire":
        random.shuffle(ports)

    resultats = {}
    verrou = threading.Lock()

    if nb_threads <= 1:
        # Exécution séquentielle (sans thread)
        for port in ports:
            resultats[port] = tester_port(ip, port, famille, proto, timeout)
    else:
        # Découpage de la liste des ports en lots pour chaque thread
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

    # Écriture du journal horodaté
    nom_log = "scan_plage_" + datetime.now().strftime("%Y%m%d_%H%M%S") + ".log"
    ecrire_log(nom_log, f"[{horodater()}] Scan plage [{port_debut}-{port_fin}] ({mode}) - Cible : {cible} ({ip})")
    ecrire_log(nom_log, f"Protocole : {proto} | Threads : {nb_threads}")
    for port in sorted(resultats.keys()):
        if resultats[port] != ETAT_FERME:
            ecrire_log(nom_log, f"  Port {port} : {resultats[port]}")
    ecrire_log(nom_log, f"Total ports ouverts : {len(ports_ouverts)} -> {ports_ouverts}")
    ecrire_log(nom_log, f"Temps d'exécution : {duree} secondes")

    return {"resultats": resultats, "ports_ouverts": ports_ouverts, "duree": duree, "log": nom_log}


def scanner_tous_les_ports(cible, nb_threads=100, proto="TCP", mode="incrementiel", timeout=0.3):
    """3. Scanner tous les ports (1 à 65535) simultanément."""
    return scanner_plage_ports(cible, 1, 65535, nb_threads=nb_threads, proto=proto, mode=mode, timeout=timeout)


def comparer_performances(cible, port_debut, port_fin, nb_threads=20, proto="TCP", timeout=0.3):
    """4. Compare le temps d'exécution sans thread (1) vs avec threads (N)."""
    res_seq = scanner_plage_ports(cible, port_debut, port_fin, nb_threads=1, proto=proto, timeout=timeout)
    res_mt = scanner_plage_ports(cible, port_debut, port_fin, nb_threads=nb_threads, proto=proto, timeout=timeout)

    gain = round(res_seq["duree"] - res_mt["duree"], 4)
    return {
        "temps_sans_thread": res_seq["duree"],
        "temps_avec_threads": res_mt["duree"],
        "gain_secondes": gain,
        "ports_ouverts": res_mt["ports_ouverts"]
    }


# Auto-test du module (comme vu dans le cours Introduction Python)
if __name__ == "__main__":
    print("--- Test unitaire du Module A (Scan de ports) ---")
    print("1. Test port unique 80 sur 127.0.0.1 :", scanner_port_unique("127.0.0.1", 80))
    print("2. Test IPv6 sur ::1 (port 80) :", scanner_port_unique("::1", 80))
    print("3. Comparatif sans thread vs 10 threads (ports 130 à 139) :")
    bilan = comparer_performances("127.0.0.1", 130, 139, nb_threads=10)
    print(bilan)