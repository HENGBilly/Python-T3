import os
import sys

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

import socket
import threading
import time
import ipaddress
from config import CHAT_HOST_IPV4, CHAT_PORT, TAILLE_BUFFER
from modules.logger import creer_journal, journaliser_ligne, cloturer_journal

def initialiser_connexion(host, port, pseudo):
    ip_obj = ipaddress.ip_address(host)
    if ip_obj.version == 6:
        famille = socket.AF_INET6
    else:
        famille = socket.AF_INET

    sock = socket.socket(famille, socket.SOCK_STREAM)
    sock.connect((host, port))
    sock.send(pseudo.encode('utf-8'))
    return sock


def ecouter_serveur(sock, etat_connexion, chemin_log):
    while etat_connexion["actif"]:
        try:
            donnees = sock.recv(TAILLE_BUFFER)
            if not donnees:
                if etat_connexion["actif"]:
                    print("\n>>> Connexion fermee par le serveur central de Paris.")
                    journaliser_ligne(chemin_log, "Deconnexion par le serveur central")
                    etat_connexion["actif"] = False
                break
            message_recu = donnees.decode('utf-8')
            print("\n" + message_recu + "\n>>> ", end="")
            journaliser_ligne(chemin_log, "Recu : " + message_recu)
        except (ConnectionResetError, BrokenPipeError, socket.error):
            if etat_connexion["actif"]:
                print("\n>>> Rupture de connexion avec le serveur de Paris !")
                journaliser_ligne(chemin_log, "Rupture inopinee avec le serveur")
                etat_connexion["actif"] = False
            break


def boucle_saisie(sock, pseudo, etat_connexion, chemin_log):
    while etat_connexion["actif"]:
        try:
            msg_client = input(">>> ")
            if not etat_connexion["actif"]:
                break
            if msg_client.strip() == "":
                continue
            sock.send(msg_client.encode('utf-8'))
            journaliser_ligne(chemin_log, "Envoye (" + pseudo + ") : " + msg_client)
            if msg_client.strip().upper() == "FIN":
                etat_connexion["actif"] = False
                break
        except (ConnectionResetError, BrokenPipeError, socket.error):
            print(">>> Impossible d'envoyer : serveur deconnecte.")
            etat_connexion["actif"] = False
            break
        except KeyboardInterrupt:
            try:
                sock.send("FIN".encode('utf-8'))
            except socket.error:
                pass
            etat_connexion["actif"] = False
            break


def lancer_client(host=CHAT_HOST_IPV4, port=CHAT_PORT, pseudo="Admin_Marseille"):
    start = time.time()
    chemin_log = creer_journal("chat_client_" + pseudo, host + ":" + str(port))
    etat_connexion = {"actif": True}

    try:
        sock = initialiser_connexion(host, port, pseudo)
    except (ValueError, socket.error) as e:
        print(">>> La connexion au serveur de chat a echoue : " + str(e))
        journaliser_ligne(chemin_log, "Echec connexion : " + str(e))
        cloturer_journal(chemin_log, round(time.time() - start, 2), "Echec de connexion")
        return

    print(">>> Connecte au serveur AH en tant que " + pseudo)
    journaliser_ligne(chemin_log, "Connexion etablie en tant que " + pseudo)

    thread_ecoute = threading.Thread(target=ecouter_serveur, args=(sock, etat_connexion, chemin_log))
    thread_ecoute.daemon = True
    thread_ecoute.start()

    boucle_saisie(sock, pseudo, etat_connexion, chemin_log)

    try:
        sock.close()
    except socket.error:
        pass

    end = time.time()
    duree = round(end - start, 2)
    print(">>> Session terminee. Duree de connexion : " + str(duree) + " secondes")
    cloturer_journal(chemin_log, duree, "Fin de session client " + pseudo)


if __name__ == "__main__":
    nom_site = input("Entrez votre pseudo administrateur (ex: Admin_Marseille) : ").strip()
    if nom_site == "":
        nom_site = "Admin_Site"
    ip_srv = input("IP du serveur Paris [127.0.0.1 ou ::1] : ").strip()
    if ip_srv == "":
        ip_srv = CHAT_HOST_IPV4
    lancer_client(ip_srv, CHAT_PORT, nom_site)