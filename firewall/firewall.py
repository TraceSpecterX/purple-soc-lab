from datetime import datetime
import logging
import json
from netfilterqueue import NetfilterQueue
from scapy.all import IP, TCP, UDP, ICMP
from decision import decidir

BANNER = r"""
███████╗ ██████╗  ██████╗   ██████╗
██╔════╝ ██╔══██╗ ██╔══██╗ ██╔═══██╗
█████╗   ██████╔╝ ██████╔╝ ██║   ██║
██╔══╝   ██╔══██╗ ██╔══██╗ ██║   ██║
███████╗ ██████╔╝ ██║  ██║ ╚██████╔╝
╚══════╝ ╚═════╝  ╚═╝  ╚═╝  ╚═════╝
 ██████╗   █████╗  ███╗   ███╗ ███████╗ ███████╗
██╔════╝  ██╔══██╗ ████╗ ████║ ██╔════╝ ██╔════╝
██║  ███╗ ███████║ ██╔████╔██║ █████╗   ███████╗
██║   ██║ ██╔══██║ ██║╚██╔╝██║ ██╔══╝   ╚════██║
╚██████╔╝ ██║  ██║ ██║ ╚═╝ ██║ ███████╗ ███████║
 ╚═════╝  ╚═╝  ╚═╝ ╚═╝     ╚═╝ ╚══════╝ ╚══════╝

       v1.0  ·  Home SOC Lab
________________________________________________

 :: Monitorización : Wazuh 4.14.8
 :: Firewall       : motor propio en Python (NFQUEUE)
 :: Autor          : TraceSpecterX
________________________________________________
"""

# --- Carga de reglas con manejo de errores -------------------------------
# Un firewall no puede caerse por un fallo en su configuración: si lo hace,
# deja la máquina sin protección. Por eso la carga va protegida.
try:
    with open("reglas.json") as f:
        config = json.load(f)
except FileNotFoundError:
    print("ERROR: no encuentro reglas.json. ¿Está en esta carpeta?")
    exit(1)
except json.JSONDecodeError:
    print("ERROR: El archivo reglas.json está mal escrito")
    exit(2)

# --- Banner de arranque (se imprime como una herramienta de verdad) ------
print(BANNER)
print(f'[*] Reglas cargadas: {len(config["reglas"])} · politica por defecto: {config["politica_por_defecto"]}')
print("[*] Escuchando la cola 0... (Ctrl+C para salir)\n")

# --- Estadísticas de la sesión -------------------------------------------
stats = {"procesados": 0, "aceptados": 0, "bloqueados": 0}

# --- Log estructurado (una línea JSON por decisión) ----------------------
logging.basicConfig(
    filename="firewall.log",
    level=logging.INFO,
    format="%(message)s"
)


# --- Motor de decisión ----------------------------------------------------
def extraer_campos(scapy_pkt):
    """Saca de un paquete IP los campos que usan las reglas (protocolo y puerto destino)."""
    if scapy_pkt.haslayer(TCP):
        return "tcp", scapy_pkt[TCP].dport
    if scapy_pkt.haslayer(UDP):
        return "udp", scapy_pkt[UDP].dport
    if scapy_pkt.haslayer(ICMP):
        return "icmp", None
    return None, None


def callback(pkt):
    scapy_pkt = IP(pkt.get_payload())
    protocolo, puerto = extraer_campos(scapy_pkt)
    print(f"Paquete de {scapy_pkt.src} -> {scapy_pkt.dst} ({protocolo or '?'}{'/' + str(puerto) if puerto else ''})")
    stats["procesados"] += 1

    # 1) Decide con el motor (reglas por origen, destino, protocolo y puerto)
    paquete = {
        "origen": scapy_pkt.src,
        "destino": scapy_pkt.dst,
        "protocolo": protocolo,
        "puerto_destino": puerto,
    }
    accion = decidir(paquete, config)

    # 2) Aplica el veredicto UNA sola vez
    if accion == "bloquear":
        pkt.drop()
        stats["bloqueados"] += 1
    else:
        pkt.accept()
        stats["aceptados"] += 1

    # 3) Registra la decisión en el log (JSON Lines)
    evento = {
        "hora": datetime.now().isoformat(timespec="seconds"),
        "accion": accion,
        "origen": scapy_pkt.src,
        "destino": scapy_pkt.dst,
        "protocolo": protocolo,
        "puerto_destino": puerto,
    }
    logging.info(json.dumps(evento))


# --- Arranque de la cola y limpieza al salir ------------------------------
nfq = NetfilterQueue()
nfq.bind(0, callback)
try:
    nfq.run()
except KeyboardInterrupt:
    print("\nCerrando...")
    print()
    print("--- Estadísticas ---")
    print(f"Procesados: {stats['procesados']}")
    print(f"Aceptados: {stats['aceptados']}")
    print(f"Bloqueados: {stats['bloqueados']}")
finally:
    nfq.unbind()
