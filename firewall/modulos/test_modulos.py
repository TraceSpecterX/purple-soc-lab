"""Tests de los módulos de análisis (evaluación de detecciones y reconstrucción).

Ejecutar desde esta carpeta:
    python3 -m pytest test_modulos.py -v
"""
import os
from datetime import timezone

import evaluacion_detecciones as ev
import reconstruccion_incidentes as rc

AQUI = os.path.dirname(os.path.abspath(__file__))
ALERTAS = os.path.join(AQUI, "ejemplos", "alerts.json")
FIREWALL = os.path.join(AQUI, "ejemplos", "firewall.log")
IP = "10.50.0.31"


# --- evaluacion_detecciones ------------------------------------------------

def test_en_ventana():
    assert ev.en_ventana("2026-11-14T19:00:00+0000", "2026-11-14", "2026-11-14")
    assert not ev.en_ventana("2026-11-13T19:00:00+0000", "2026-11-14", None)


def test_leer_alertas_cuenta_tecnicas_y_filtra_agente():
    reglas, total = ev.leer_alertas(ALERTAS, IP, "ubuntu-victima", None, None, ev.MAPA_REGLAS)
    # El XSS (100135) y el LFI (100130) deben estar
    assert "100135" in reglas and "100130" in reglas
    # La enumeración local (100120/100121) entra por ser del agente objetivo
    assert "100120" in reglas and "100121" in reglas
    # La alerta de wazuh-server (80703) NO entra: ni es la IP ni es el agente objetivo
    assert "80703" not in reglas
    assert total >= 8


def test_estado_firewall_detecta_bloqueo_egress():
    fw = ev.estado_firewall(FIREWALL, IP, None, None)
    assert fw["vio"] is True
    puertos = [b[2] for b in fw["bloqueos"]]
    assert 4444 in puertos


def test_matriz_incluye_fila_de_egress_solo_firewall():
    reglas, _ = ev.leer_alertas(ALERTAS, IP, "ubuntu-victima", None, None, ev.MAPA_REGLAS)
    fw = ev.estado_firewall(FIREWALL, IP, None, None)
    filas = ev.construir_matriz(reglas, fw, ev.MAPA_REGLAS)
    egress = [f for f in filas if "Egress" in f["tecnica"]]
    assert egress and egress[0]["deteccion"].startswith("⚠️")
    # En las técnicas web el firewall "registró", nunca "bloqueó"
    web = [f for f in filas if f["tecnica"] == "XSS reflejado"][0]
    assert web["firewall"] == "registró"


# --- reconstruccion_incidentes ---------------------------------------------

def test_a_utc_normaliza_offset_y_hora_local():
    # Wazuh en UTC
    dt1 = rc.a_utc("2026-11-14T19:21:40.100+0000", rc.parse_tz("+01:00"))
    assert dt1.tzinfo == timezone.utc and dt1.hour == 19
    # firewall sin offset: hora local +01:00 -> 19:21 UTC
    dt2 = rc.a_utc("2026-11-14T20:21:40", rc.parse_tz("+01:00"))
    assert dt2.hour == 19


def test_cronologia_ordenada_y_sin_otros_agentes():
    tz = rc.parse_tz("+01:00")
    ev_fw = rc.eventos_firewall(FIREWALL, IP, tz, None, None)
    ev_wz = rc.eventos_wazuh(ALERTAS, IP, "ubuntu-victima", tz, None, None)
    eventos = sorted(ev_fw + ev_wz, key=lambda e: e[0])
    # Ordenados de forma ascendente
    assert eventos == sorted(eventos, key=lambda e: e[0])
    # La alerta de wazuh-server (80703) no aparece
    assert all("80703" not in texto for _, _, texto in eventos)
