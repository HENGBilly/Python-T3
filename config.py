import os

# Racine absolue du projet AH_Admin_Toolbox_T3/
BASE_DIR = os.path.dirname(os.path.abspath(__file__))

# Chemin garanti vers AH_Admin_Toolbox_T3/logs/
LOGS_DIR = os.path.join(BASE_DIR, "logs")

DEFAULT_TIMEOUT_PORT = 0.5
DEFAULT_THREADS_PORTS = 20

CHAT_HOST_IPV4 = "127.0.0.1"
CHAT_HOST_IPV6 = "::1"
CHAT_PORT = 12810
TAILLE_BUFFER = 1024
MAX_CLIENTS = 3