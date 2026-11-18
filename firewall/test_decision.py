"""Pruebas del motor de decisión (sin red, sin NFQUEUE, sin scapy).

Uso:  python3 test_decision.py
"""
import json
import pathlib

from decision import decidir

CONFIG = json.loads((pathlib.Path(__file__).parent / "reglas.json").read_text(encoding="utf-8"))


def paquete(origen, destino, protocolo=None, puerto=None):
    return {"origen": origen, "destino": destino, "protocolo": protocolo, "puerto_destino": puerto}


def test_regla_antigua_por_origen_sigue_funcionando():
    # Kali (10.50.0.30) bloqueado por la regla original, sea cual sea el protocolo
    assert decidir(paquete("10.50.0.30", "10.50.0.20", "icmp"), CONFIG) == "bloquear"
    assert decidir(paquete("10.50.0.30", "10.50.0.20", "tcp", 80), CONFIG) == "bloquear"


def test_reverse_shell_del_portal_a_kali_bloqueada():
    assert decidir(paquete("10.50.0.20", "10.50.0.30", "tcp", 2121), CONFIG) == "bloquear"


def test_mismo_destino_otro_puerto_no_bloqueado():
    # 8080 no tiene regla: la regla de la reverse shell (2121) no bloquea otros puertos
    assert decidir(paquete("10.50.0.20", "10.50.0.30", "tcp", 8080), CONFIG) == "aceptar"


def test_exfiltracion_4444_bloqueada():
    # Regla exfil-ubuntu-kali (fase 8): portal -> Kali por 4444/tcp
    assert decidir(paquete("10.50.0.20", "10.50.0.30", "tcp", 4444), CONFIG) == "bloquear"


def test_mismo_puerto_otro_protocolo_no_bloqueado():
    assert decidir(paquete("10.50.0.20", "10.50.0.30", "udp", 2121), CONFIG) == "aceptar"


def test_sentido_contrario_no_bloqueado_por_la_regla_de_salida():
    # Kali -> portal:2121 no es la regla de egress (la regla de Kali se aplica por origen, no por puerto)
    assert decidir(paquete("10.50.0.20", "10.50.0.10", "tcp", 2121), CONFIG) == "aceptar"


def test_trafico_normal_acepta_por_politica_por_defecto():
    assert decidir(paquete("10.50.0.20", "10.50.0.10", "tcp", 443), CONFIG) == "aceptar"


def test_primera_regla_que_coincide_manda():
    config = {
        "politica_por_defecto": "aceptar",
        "reglas": [
            {"origen": "10.0.0.1", "accion": "aceptar"},
            {"origen": "10.0.0.1", "accion": "bloquear"},
        ],
    }
    assert decidir(paquete("10.0.0.1", "10.0.0.2", "tcp", 22), config) == "aceptar"


if __name__ == "__main__":
    pruebas = [v for k, v in dict(globals()).items() if k.startswith("test_")]
    for prueba in pruebas:
        prueba()
        print(f"[OK] {prueba.__name__}")
    print(f"\n{len(pruebas)} pruebas superadas")
