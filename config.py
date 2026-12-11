import os

# Racine absolue du projet AH_Admin_Toolbox_T3/
BASE_DIR = os.path.dirname(os.path.abspath(__file__))

# Chemin garanti vers AH_Admin_Toolbox_T3/logs/
LOGS_DIR = os.path.join(BASE_DIR, "logs")

# Paramètres réseau par défaut (Modules A & B)
DEFAULT_TIMEOUT_PORT = 0.5
DEFAULT_THREADS_PORTS = 20