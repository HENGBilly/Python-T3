import os
import sys

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if BASE_DIR not in sys.path:
    sys.path.insert(0, BASE_DIR)

import socket
import threading
import datetime
import time
import ipaddress
from config import CHAT_HOST_IPV4, CHAT_PORT, TAILLE_BUFFER, MAX_CLIENTS
from modules.logger import creer_journal, journaliser_ligne, cloturer_journal

clients_connectes = {}
verrou = threading.Lock()


def detecter_famille(host):
    ip_obj = ipaddress.ip_address(host)
    if ip_obj.version == 6:
        return socket.AF_INET6
    return socket.AF_INET


def diffuser_message(message, expediteur, chemin_log):
    heure = datetime.datetime.now().time().strftime('%H:%M:%S')
    verrou.acquire()
    try:
        if expediteur is not None and expediteur in clients_connectes:
            pseudo = clients_connectes[expediteur]
            texte_final = "[" + heure + "] [" + pseudo + "] : " + message
        else:
            texte_final = "[" + heure + "] [SERVEUR] : " + message

        liste_sockets = list(clients_connectes.keys())
    finally:
        verrou.release()

    print(texte_final)
    journaliser_ligne(chemin_log, texte_final)

    for sock_client in liste_sockets:
        if sock_client != expediteur:
            try:
                sock_client.send(texte_final.encode('utf-8'))
            except socket.error:
                retirer_client(sock_client, chemin_log)


def retirer_client(conn_socket, chemin_log):
    pseudo = None
    verrou.acquire()
    try:
        if conn_socket in clients_connectes:
            pseudo = clients_connectes[conn_socket]
            del clients_connectes[conn_socket]
    finally:
        verrou.release()

    try:
        conn_socket.close()
    except socket.error:
        pass

    if pseudo is not None:
        diffuser_message(pseudo + " a quitte le chat.", None, chemin_log)


def gerer_client(conn_socket, adresse, chemin_log):
    try:
        data_pseudo = conn_socket.recv(TAILLE_BUFFER)
        if not data_pseudo:
            conn_socket.close()
            return
        pseudo = data_pseudo.decode('utf-8').strip()

        verrou.acquire()
        try:
            clients_connectes[conn_socket] = pseudo
        finally:
            verrou.release()

        conn_socket.send(("Bienvenue sur le chat AH, " + pseudo + " ! Tapez FIN pour quitter.").encode('utf-8'))
        diffuser_message(pseudo + " (" + str(adresse[0]) + ") a rejoint le chat.", conn_socket, chemin_log)

        while True:
            data = conn_socket.recv(TAILLE_BUFFER)
            if not data:
                break
            message = data.decode('utf-8').strip()
            if message.upper() == "FIN":
                break
            if message != "":
                diffuser_message(message, conn_socket, chemin_log)

    except (ConnectionResetError, BrokenPipeError, socket.error):
        pass
    finally:
        retirer_client(conn_socket, chemin_log)


def demarrer_serveur(host=CHAT_HOST_IPV4, port=CHAT_PORT, famille=None):
    start = time.time()
    if famille is None:
        famille = detecter_famille(host)

    chemin_log = creer_journal("chat_serveur", host + ":" + str(port))
    serveur_socket = socket.socket(famille, socket.SOCK_STREAM)
    serveur_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)

    try:
        serveur_socket.bind((host, port))
        serveur_socket.listen(5)
        print(">>> Serveur Chat AH actif sur " + host + ":" + str(port) + " (Ctrl+C pour arreter)")
        journaliser_ligne(chemin_log, "Demarrage serveur chat sur " + host + ":" + str(port))

        while True:
            conn_socket, adresse = serveur_socket.accept()
            verrou.acquire()
            nb_actuels = len(clients_connectes)
            verrou.release()

            if nb_actuels >= MAX_CLIENTS:
                conn_socket.send("Serveur plein (3 sites maximum connectes).".encode('utf-8'))
                conn_socket.close()
                journaliser_ligne(chemin_log, "Connexion refusee (limite atteinte) : " + str(adresse[0]))
                continue

            thread_client = threading.Thread(target=gerer_client, args=(conn_socket, adresse, chemin_log))
            thread_client.daemon = True
            thread_client.start()

    except OSError as e:
        print("Erreur critique serveur chat : " + str(e))
        journaliser_ligne(chemin_log, "Erreur critique : " + str(e))
    except KeyboardInterrupt:
        print("\n>>> Arret manuel du serveur chat...")
    finally:
        verrou.acquire()
        for s in list(clients_connectes.keys()):
            try:
                s.close()
            except socket.error:
                pass
        clients_connectes.clear()
        verrou.release()
        serveur_socket.close()
        end = time.time()
        duree = round(end - start, 2)
        print(">>> Duree d'execution du serveur : " + str(duree) + " secondes")
        cloturer_journal(chemin_log, duree, "Arret propre du serveur de chat AH")


if __name__ == "__main__":
    ip_ecoute = input("IP d'ecoute du serveur Paris [127.0.0.1 ou ::1] : ").strip()
    if ip_ecoute == "":
        ip_ecoute = CHAT_HOST_IPV4
    demarrer_serveur(ip_ecoute, CHAT_PORT)