import os
import datetime
import threading
from config import LOGS_DIR

verrou_log = threading.Lock()


def creer_journal(type_operation, cible, dossier=LOGS_DIR):
    """Crée un fichier journal horodaté dans AH_Admin_Toolbox_T3/logs/."""
    os.makedirs(dossier, exist_ok=True)

    maintenant = datetime.datetime.now()
    horodatage_fichier = maintenant.strftime("%Y%m%d_%H%M%S")
    chemin_log = os.path.join(dossier, f"{type_operation}_{horodatage_fichier}.log")

    with verrou_log:
        with open(chemin_log, "w", encoding="utf-8") as f:
            f.write("============================================================\n")
            f.write(f"JOURNAL D'ACTIVITÉ — AMERICAN HOSPITAL ({type_operation.upper()})\n")
            f.write(f"Date   : {maintenant.strftime('%Y-%m-%d')}\n")
            f.write(f"Heure  : {maintenant.strftime('%H:%M:%S')}\n")
            f.write(f"Cible  : {cible}\n")
            f.write("============================================================\n\n")

    return chemin_log


def journaliser_ligne(chemin_log, message):
    """Ajoute une ligne horodatée dans le fichier log de manière thread-safe."""
    if not chemin_log:
        return
    heure = datetime.datetime.now().strftime("%H:%M:%S")
    with verrou_log:
        with open(chemin_log, "a", encoding="utf-8") as f:
            f.write(f"[{heure}] {message}\n")


def cloturer_journal(chemin_log, duree_totale, resume=""):
    """Inscrit le bilan et le temps d'exécution total (End - Start) en pied de rapport."""
    if not chemin_log:
        return
    with verrou_log:
        with open(chemin_log, "a", encoding="utf-8") as f:
            f.write("\n------------------------------------------------------------\n")
            if resume:
                f.write(f"Bilan : {resume}\n")
            f.write(f"Temps d'exécution total : {duree_totale:.4f} secondes\n")
            f.write("============================================================\n")