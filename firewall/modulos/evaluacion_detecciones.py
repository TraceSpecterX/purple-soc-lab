#!/usr/bin/env python3
"""
evaluacion_detecciones.py — Matriz purple automática (ataque ↔ detección).

Cruza las alertas de Wazuh (alerts.json) con el registro del firewall propio
(firewall.log) para una IP de atacante y una ventana de fechas, y construye la
matriz de detección: por cada técnica, qué vio Wazuh (regla y nivel) y qué hizo el
firewall (registrar el tráfico o bloquear egress).

En vez de montar la matriz purple a mano, se genera leyendo las evidencias reales.

Uso:
    python3 evaluacion_detecciones.py \
        --alertas  alerts.json \
        --firewall firewall.log \
        --ip 10.50.0.31 \
        [--agente ubuntu-victima] \
        [--desde 2026-11-14] [--hasta 2026-11-14] \
        [--salida matriz-purple.md] [--mapa mapa-reglas.json]

Formatos esperados:
  - alerts.json : una alerta de Wazuh por línea (JSON Lines), como
                  /var/ossec/logs/alerts/alerts.json
  - firewall.log: una decisión por línea (JSON Lines) del motor del firewall.
"""
import argparse
import json
import sys
from collections import defaultdict

# Mapa regla de Wazuh → técnica. "ambito": red (el firewall ve el tráfico) o local
# (post-explotación en el host, sin IP de red). Ampliable con --mapa (JSON).
MAPA_REGLAS = {
    "100134": {"tecnica": "Escaneo de directorios",  "mitre": "T1595/T1083", "owasp": "—",   "ambito": "red"},
    "31151":  {"tecnica": "Escaneo (múltiples 4xx)", "mitre": "T1595",       "owasp": "—",   "ambito": "red"},
    "31101":  {"tecnica": "Escaneo (errores 400)",   "mitre": "T1595",       "owasp": "—",   "ambito": "red"},
    "100131": {"tecnica": "Inyección SQL",           "mitre": "T1190",       "owasp": "A03", "ambito": "red"},
    "31122":  {"tecnica": "Inyección SQL",           "mitre": "T1190",       "owasp": "A03", "ambito": "red"},
    "100132": {"tecnica": "Inyección de comandos",   "mitre": "T1059",       "owasp": "A03", "ambito": "red"},
    "100133": {"tecnica": "Inyección de comandos",   "mitre": "T1059",       "owasp": "A03", "ambito": "red"},
    "100130": {"tecnica": "Path traversal / LFI",    "mitre": "T1083",       "owasp": "A01", "ambito": "red"},
    "100135": {"tecnica": "XSS reflejado",           "mitre": "T1059.007",   "owasp": "A03", "ambito": "red"},
    "100120": {"tecnica": "Enumeración local",       "mitre": "T1082",       "owasp": "—",   "ambito": "local"},
    "100121": {"tecnica": "Enumeración local",       "mitre": "T1082",       "owasp": "—",   "ambito": "local"},
}


def en_ventana(ts, desde, hasta):
    d = (ts or "")[:10]
    if not d:
        return False
    if desde and d < desde:
        return False
    if hasta and d > hasta:
        return False
    return True


def cargar_mapa(ruta):
    if not ruta:
        return MAPA_REGLAS
    with open(ruta, encoding="utf-8") as f:
        extra = json.load(f)
    mapa = dict(MAPA_REGLAS)
    mapa.update(extra)  # el externo manda sobre el interno
    return mapa


def leer_alertas(ruta, ip, agente, desde, hasta, mapa):
    """Agrupa las alertas relevantes por regla.

    Una alerta cuenta si su srcip es el atacante (ataque de red) o si no tiene
    srcip pero es una técnica local del mapa (enumeración...) en el agente objetivo.
    """
    reglas = defaultdict(lambda: {"count": 0, "level": 0, "desc": ""})
    total = 0
    with open(ruta, encoding="utf-8", errors="replace") as f:
        for linea in f:
            linea = linea.strip()
            if not linea:
                continue
            try:
                a = json.loads(linea)
            except json.JSONDecodeError:
                continue
            if not en_ventana(a.get("timestamp", ""), desde, hasta):
                continue
            srcip = (a.get("data") or {}).get("srcip")
            rid = str((a.get("rule") or {}).get("id", ""))
            nombre_agente = (a.get("agent") or {}).get("name")
            es_red = srcip == ip
            es_local = (
                srcip is None
                and rid in mapa and mapa[rid].get("ambito") == "local"
                and (not agente or nombre_agente == agente)
            )
            if not (es_red or es_local):
                continue
            r = a.get("rule") or {}
            ref = reglas[rid]
            ref["count"] += 1
            ref["level"] = max(ref["level"], r.get("level", 0))
            ref["desc"] = r.get("description", "")
            total += 1
    return reglas, total


def estado_firewall(ruta, ip, desde, hasta):
    """Qué hizo el firewall con la IP: ¿registró su tráfico? ¿qué egress bloqueó?"""
    if not ruta:
        return None
    vio = False
    bloqueos = set()
    try:
        with open(ruta, encoding="utf-8", errors="replace") as f:
            for linea in f:
                linea = linea.strip()
                if not linea:
                    continue
                try:
                    e = json.loads(linea)
                except json.JSONDecodeError:
                    continue
                if ip not in (e.get("origen"), e.get("destino")):
                    continue
                if not en_ventana(e.get("hora", ""), desde, hasta):
                    continue
                vio = True
                if e.get("accion") == "bloquear":
                    bloqueos.add((e.get("origen"), e.get("destino"), e.get("puerto_destino")))
    except FileNotFoundError:
        return None
    return {"vio": vio, "bloqueos": sorted(bloqueos, key=lambda b: (b[2] or 0))}


def columna_firewall(ambito, fw):
    if ambito == "local":
        return "—"                 # es un evento local del host, no de red
    if fw is None:
        return "sin datos"
    return "registró" if fw["vio"] else "no vio"


def construir_matriz(reglas, fw, mapa):
    """Agrupa las reglas por técnica y arma las filas de la matriz."""
    tecnicas = {}
    for rid, info in reglas.items():
        meta = mapa.get(rid, {"tecnica": f"Regla {rid}", "mitre": "—", "owasp": "—", "ambito": "red"})
        t = tecnicas.setdefault(meta["tecnica"], {
            "mitre": meta["mitre"], "owasp": meta["owasp"], "ambito": meta["ambito"],
            "reglas": [], "level": 0, "count": 0,
        })
        t["reglas"].append(rid)
        t["level"] = max(t["level"], info["level"])
        t["count"] += info["count"]

    filas = []
    for tecnica, t in sorted(tecnicas.items(), key=lambda kv: -kv[1]["level"]):
        wazuh = f"{' / '.join(sorted(t['reglas']))} · nivel {t['level']} · {t['count']} alertas"
        filas.append({
            "tecnica": tecnica, "mitre": t["mitre"], "owasp": t["owasp"],
            "wazuh": wazuh, "firewall": columna_firewall(t["ambito"], fw),
            "deteccion": "✅ Detectado" if t["count"] > 0 else "❌ No detectado",
        })

    # Egress bloqueado por el firewall que Wazuh no alertó (p. ej. reverse shell).
    if fw:
        for origen, destino, puerto in fw["bloqueos"]:
            filas.append({
                "tecnica": f"Egress bloqueado (puerto {puerto})", "mitre": "T1059", "owasp": "—",
                "wazuh": "— (sin alerta)", "firewall": "bloqueó",
                "deteccion": "⚠️ Solo firewall",
            })
    return filas


def a_markdown(filas, ip):
    out = [
        f"# Matriz de detección (purple) — atacante `{ip}`",
        "",
        "Generada automáticamente a partir de las alertas de Wazuh y el registro del firewall.",
        "",
        "| Técnica | MITRE | OWASP | Wazuh | Firewall | Detección |",
        "|---|---|---|---|---|---|",
    ]
    for f in filas:
        out.append(f"| {f['tecnica']} | {f['mitre']} | {f['owasp']} | {f['wazuh']} | {f['firewall']} | {f['deteccion']} |")
    out.append("")
    return "\n".join(out)


def main():
    p = argparse.ArgumentParser(description="Matriz purple automática (ataque ↔ detección).")
    p.add_argument("--alertas", required=True, help="alerts.json de Wazuh (JSON Lines)")
    p.add_argument("--firewall", help="firewall.log del motor (JSON Lines)")
    p.add_argument("--ip", required=True, help="IP del atacante (ej. 10.50.0.31)")
    p.add_argument("--agente", help="nombre del agente objetivo, para las técnicas locales (ej. ubuntu-victima)")
    p.add_argument("--desde", help="fecha mínima YYYY-MM-DD")
    p.add_argument("--hasta", help="fecha máxima YYYY-MM-DD")
    p.add_argument("--mapa", help="JSON con reglas extra regla→técnica")
    p.add_argument("--salida", help="archivo .md de salida (si no, por pantalla)")
    args = p.parse_args()

    mapa = cargar_mapa(args.mapa)
    reglas, total = leer_alertas(args.alertas, args.ip, args.agente, args.desde, args.hasta, mapa)
    if total == 0:
        print(f"[!] No hay alertas para {args.ip} en el rango indicado.", file=sys.stderr)
    fw = estado_firewall(args.firewall, args.ip, args.desde, args.hasta)
    filas = construir_matriz(reglas, fw, mapa)
    md = a_markdown(filas, args.ip)

    if args.salida:
        with open(args.salida, "w", encoding="utf-8") as f:
            f.write(md)
        print(f"[+] Matriz escrita en {args.salida} ({len(filas)} filas, {total} alertas).")
    else:
        print(md)


if __name__ == "__main__":
    main()
