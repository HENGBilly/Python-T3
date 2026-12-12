import sys
import socket

from config import CHAT_HOST_IPV4, CHAT_PORT

# Import du Module A (Scan de ports)
from modules.port_scanner import (
    scanner_port_unique,
    scanner_plage_ports,
    scanner_tous_les_ports,
    comparer_performances,
    ETAT_FERME
)

# Import du Module B (Scan réseau IPv4/IPv6 & DNS)
from modules.network_scanner import (
    sonder_hote,
    resolution_dns,
    scanner_plage_ip,
    scanner_reseau_cidr,
    scanner_multi_vlans,
    comparer_performances_reseau
)

# Import du Module C (Chat interne multi-sites)
from chat.chat_server import demarrer_serveur
from chat.chat_client import lancer_client


def afficher_banniere_legale():
    """Affiche l'avertissement légal obligatoire avant tout audit réseau."""
    print("=================================================================")
    print("   BOÎTE À OUTILS D'ADMINISTRATION — AMERICAN HOSPITAL (T3)       ")
    print("=================================================================")
    print(" [!] AVERTISSEMENT LÉGAL : Tout scan de ports ou de réseau est")
    print("     strictement interdit sans autorisation explicite préalable.")
    print("     Usage réservé aux administrateurs habilités de la DSI.")
    print("=================================================================")


def menu_module_a():
    """Sous-menu interactif pour le Module A (Scan de ports TCP/UDP IPv4/IPv6)."""
    while True:
        print("\n--- MODULE A : SCAN DE PORTS (IPv4 / IPv6) ---")
        print("1. Scanner un port spécifique")
        print("2. Scanner une plage de ports (incrémental ou aléatoire)")
        print("3. Scanner tous les ports simultanément (1 à 65535)")
        print("4. Comparer les performances (Sans thread vs Multithread)")
        print("0. Retour au menu principal")

        choix = input("Votre choix : ").strip()

        try:
            if choix == "1":
                cible = input("IP ou nom d'hôte cible (ex: 127.0.0.1 ou ::1) : ").strip()
                port = int(input("Numéro de port (0 - 65535) : ").strip())
                proto = input("Protocole [TCP/UDP] (défaut TCP) : ").strip().upper() or "TCP"

                res = scanner_port_unique(cible, port, proto=proto)
                print(f"\n-> Port {res['port']} ({proto}) : {res['etat']}")
                print(f"-> Temps : {res['duree']}s | Log : logs/{res['log']}")

            elif choix == "2":
                cible = input("IP ou nom d'hôte cible : ").strip()
                debut = int(input("Port de début : ").strip())
                fin = int(input("Port de fin : ").strip())
                proto = input("Protocole [TCP/UDP] (défaut TCP) : ").strip().upper() or "TCP"
                mode = input("Mode [incrementiel/aleatoire] (défaut incrementiel) : ").strip().lower() or "incrementiel"
                nb_threads = int(input("Nombre de threads (ex: 20, ou 1 pour séquentiel) : ").strip() or "20")

                print("Scan en cours...")
                res = scanner_plage_ports(cible, debut, fin, nb_threads=nb_threads, proto=proto, mode=mode)
                print(f"\n-> Ports ouverts ({len(res['ports_ouverts'])}) : {res['ports_ouverts']}")
                for p, etat in sorted(res["resultats"].items()):
                    if etat != ETAT_FERME:
                        print(f"   Port {p} : {etat}")
                print(f"-> Temps : {res['duree']}s | Log : logs/{res['log']}")

            elif choix == "3":
                cible = input("IP ou nom d'hôte cible : ").strip()
                proto = input("Protocole [TCP/UDP] (défaut TCP) : ").strip().upper() or "TCP"
                mode = input("Mode [incrementiel/aleatoire] (défaut incrementiel) : ").strip().lower() or "incrementiel"
                nb_threads = int(input("Nombre de threads (défaut 100) : ").strip() or "100")

                print("Scan complet des 65 535 ports en cours...")
                res = scanner_tous_les_ports(cible, nb_threads=nb_threads, proto=proto, mode=mode)
                print(f"\n-> Ports ouverts ({len(res['ports_ouverts'])}) : {res['ports_ouverts']}")
                print(f"-> Temps total : {res['duree']}s | Log : logs/{res['log']}")

            elif choix == "4":
                cible = input("IP ou nom d'hôte cible (ex: 127.0.0.1) : ").strip()
                debut = int(input("Port de début (ex: 130) : ").strip())
                fin = int(input("Port de fin (ex: 139) : ").strip())
                nb_threads = int(input("Nombre de threads à comparer (ex: 10) : ").strip() or "10")

                print("Exécution du benchmark en cours...")
                bilan = comparer_performances(cible, debut, fin, nb_threads=nb_threads)
                print("\n--- RÉSULTAT DU BENCHMARK ---")
                print(f"Temps SANS thread (1)       : {bilan['temps_sans_thread']}s")
                print(f"Temps AVEC threads ({nb_threads})    : {bilan['temps_avec_threads']}s")
                print(f"Gain obtenu                 : {bilan['gain_secondes']}s")
                print(f"Ports ouverts détectés      : {bilan['ports_ouverts']}")

            elif choix == "0":
                break
            else:
                print("Choix invalide.")

        except ValueError as e:
            print(f"[ERREUR SAISIE] {e}")
        except socket.gaierror:
            print("[ERREUR DNS] Nom de machine introuvable.")
        except Exception as e:
            print(f"[ERREUR] {e}")


def menu_module_b():
    """Sous-menu interactif pour le Module B (Scan réseau IPv4/IPv6 & DNS)."""
    while True:
        print("\n--- MODULE B : SCAN RÉSEAU IPv4 / IPv6 & DNS ---")
        print("1. Scanner une adresse IP spécifique (IPv4 / IPv6)")
        print("2. Scanner un nom de machine / URL (Résolution DNS)")
        print("3. Scanner une plage d'adresses IP (Reverse DNS)")
        print("4. Scanner tout un réseau (Sous-réseau CIDR ou multi-VLANs)")
        print("5. Comparer les performances (Sans thread vs Multithread)")
        print("0. Retour au menu principal")

        choix = input("Votre choix : ").strip()

        try:
            if choix == "1":
                ip = input("Adresse IP cible (ex: 127.0.0.1 ou ::1) : ").strip()
                sonder_hote(ip)

            elif choix == "2":
                hote = input("Nom de machine ou URL (ex: localhost, esgi.fr) : ").strip()
                resolution_dns(hote)

            elif choix == "3":
                debut = input("IP de début (ex: 192.168.1.1) : ").strip()
                fin = input("IP de fin (ex: 192.168.1.30) : ").strip()
                nb_threads = int(input("Nombre de threads (défaut 30) : ").strip() or "30")
                scanner_plage_ip(debut, fin, nb_threads=nb_threads)

            elif choix == "4":
                saisie = input("Sous-réseau(x) CIDR séparés par des virgules (ex: 192.168.1.0/24) : ").strip()
                vlans = [v.strip() for v in saisie.split(",") if v.strip()]
                nb_threads = int(input("Nombre de threads (défaut 40) : ").strip() or "40")

                if len(vlans) == 1:
                    scanner_reseau_cidr(vlans[0], nb_threads=nb_threads)
                elif len(vlans) > 1:
                    scanner_multi_vlans(vlans, nb_threads=nb_threads)
                else:
                    print("Aucun sous-réseau saisi.")

            elif choix == "5":
                cible = input("Réseau CIDR à bencher (ex: 192.168.1.0/24) : ").strip()
                nb_threads = int(input("Nombre de threads à comparer (défaut 40) : ").strip() or "40")
                comparer_performances_reseau(cible, nb_threads=nb_threads)

            elif choix == "0":
                break
            else:
                print("Choix invalide.")

        except ValueError as e:
            print(f"[ERREUR SAISIE] {e}")
        except Exception as e:
            print(f"[ERREUR] {e}")


def menu_module_c():
    """Sous-menu interactif pour le Module C (Chat interne multi-sites)."""
    print("\n--- MODULE C : CHAT INTERNE MULTI-SITES ---")
    print("Pour simuler l'architecture complète, ouvrez 4 terminaux dans Python-T3 :")
    print("  - Terminal 1 (Serveur Paris) : python chat/chat_server.py")
    print("  - Terminaux 2 à 4 (Clients)  : python chat/chat_client.py")
    print("\n1. Démarrer le serveur de chat maintenant (Siège Paris)")
    print("2. Démarrer un client de chat maintenant (Site régional)")
    print("0. Retour au menu principal")

    sous_choix = input("Votre choix : ").strip()
    if sous_choix == "1":
        hote = input(f"IP d'écoute [{CHAT_HOST_IPV4} ou ::1] : ").strip() or CHAT_HOST_IPV4
        demarrer_serveur(hote, CHAT_PORT)
    elif sous_choix == "2":
        pseudo = input("Votre pseudo (ex: Admin_Marseille) : ").strip() or "Admin_Site"
        hote = input(f"IP du serveur Paris [{CHAT_HOST_IPV4} ou ::1] : ").strip() or CHAT_HOST_IPV4
        lancer_client(hote, CHAT_PORT, pseudo)
    elif sous_choix != "0":
        print("Choix invalide.")


def main():
    afficher_banniere_legale()

    while True:
        print("\n================ MENU PRINCIPAL ADMIN AH ================")
        print("1. [Module A] Scan de ports (IPv4 / IPv6, TCP / UDP)")
        print("2. [Module B] Scan réseau, DNS, Reverse DNS & VLANs")
        print("3. [Module C] Chat interne multi-sites (Serveur / Clients)")
        print("0. Quitter la boîte à outils")

        choix = input("Sélectionnez un module : ").strip()

        if choix == "1":
            menu_module_a()
        elif choix == "2":
            menu_module_b()
        elif choix == "3":
            menu_module_c()
        elif choix == "0":
            print("Fermeture de la boîte à outils d'administration. Au revoir.")
            sys.exit(0)
        else:
            print("Option invalide, veuillez réessayer.")


if __name__ == "__main__":
    main()