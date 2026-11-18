#!/usr/bin/env python3
"""Genera reglas de bloqueo para el motor de firewall a partir de los logs del honeypot.

SSH (cowrie.json): intentos de login (fallidos y aceptados) por IP. Umbral: 20.
Web (access log de nginx, formato combinado), por IP y día del log:
  - 5 peticiones a rutas señuelo (logins falsos, /admin, WordPress, phpMyAdmin, carpeta confidencial)
  - 30 respuestas 4xx
  - 1 ataque claro (inyección SQL, XSS, path traversal, inyección de comandos)

Cada IP que alcanza algún umbral y no está en la lista blanca se añade a reglas.json
como una regla "bloquear" por origen. El motor (firewall.py) no cambia: solo cambian
sus datos.

Sin --aplicar solo muestra lo que haría (modo manual, para revisar antes de bloquear).

Uso:
    sudo ./venv/bin/python generar-bloqueos.py                 # revisar
    sudo ./venv/bin/python generar-bloqueos.py --aplicar --reiniciar
"""
import argparse
import ipaddress
import json
import os
import re
import subprocess
import sys
import tempfile
from collections import Counter
from urllib.parse import unquote_plus

EVENTOS_LOGIN = {"cowrie.login.failed", "cowrie.login.success"}
NOMBRE_REGLA = "honeypot-auto"
NOMBRE_REGLA_WEB = "honeypot-web-auto"

LINEA_NGINX = re.compile(r'^(\S+) \S+ \S+ \[[^\]]*\] "(?:\S+) (\S+)[^"]*" (\d{3}) ')
SENUELOS = re.compile(r"^/(intranet/acceso|intranet/confidencial|admin|login\.php|wp-login\.php|wp-admin|phpmyadmin)", re.I)
ATAQUE = re.compile(
    r"(\.\./|/etc/passwd|<script|javascript:|union\s+select|'\s*(or|and)\s|'\s*--"
    r"|;\s*(cat|id|wget|curl|bash|sh)\b|\$\(|`|/dev/tcp/|sleep\(\d)", re.I)


def contar_intentos(ruta_log):
    """Devuelve un Counter {ip: intentos de login} leyendo cowrie.json (JSON Lines)."""
    intentos = Counter()
    with open(ruta_log, encoding="utf-8", errors="replace") as f:
        for linea in f:
            try:
                evento = json.loads(linea)
            except json.JSONDecodeError:
                continue  # línea incompleta o dañada: se ignora
            if evento.get("eventid") in EVENTOS_LOGIN and evento.get("src_ip"):
                intentos[evento["src_ip"]] += 1
    return intentos


def contar_web(ruta_log):
    """Devuelve (señuelos, errores_4xx, ataques) como Counter por IP, leyendo el access log de nginx."""
    senuelos, errores, ataques = Counter(), Counter(), Counter()
    if not ruta_log or not os.path.exists(ruta_log):
        return senuelos, errores, ataques
    with open(ruta_log, encoding="utf-8", errors="replace") as f:
        for linea in f:
            m = LINEA_NGINX.match(linea)
            if not m:
                continue
            ip, ruta, estado = m.group(1), m.group(2), int(m.group(3))
            decodificada = unquote_plus(unquote_plus(ruta))   # doble decodificación: %252e -> %2e -> .
            if SENUELOS.match(decodificada):
                senuelos[ip] += 1
            if 400 <= estado < 500:
                errores[ip] += 1
            if ATAQUE.search(decodificada):
                ataques[ip] += 1
    return senuelos, errores, ataques


def leer_lista_blanca(ruta):
    """Lee IPs o redes (una por línea, admite comentarios con #)."""
    redes = []
    if not os.path.exists(ruta):
        return redes
    with open(ruta, encoding="utf-8") as f:
        for linea in f:
            linea = linea.split("#", 1)[0].strip()
            if linea:
                redes.append(ipaddress.ip_network(linea, strict=False))
    return redes


def protegida(ip, lista_blanca):
    """True si la IP no debe bloquearse: está en la lista blanca o no es una IP válida."""
    try:
        direccion = ipaddress.ip_address(ip)
    except ValueError:
        return True
    return any(direccion in red for red in lista_blanca)


def ya_bloqueadas(config):
    return {r["origen"] for r in config["reglas"] if r.get("accion") == "bloquear" and "origen" in r}


def guardar(ruta, config):
    """Escritura atómica: el motor nunca lee un reglas.json a medio escribir."""
    carpeta = os.path.dirname(os.path.abspath(ruta))
    fd, temporal = tempfile.mkstemp(dir=carpeta, suffix=".tmp")
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(config, f, indent=2, ensure_ascii=False)
        f.write("\n")
    os.chmod(temporal, 0o644)
    os.replace(temporal, ruta)


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--log", default="/home/cowrie/cowrie/var/log/cowrie/cowrie.json")
    p.add_argument("--reglas", default="/opt/ebro-firewall/reglas.json")
    p.add_argument("--lista-blanca", default="/opt/ebro-firewall/lista-blanca.txt")
    p.add_argument("--log-web", default="/var/log/nginx/ebro-access.log")
    p.add_argument("--umbral", type=int, default=20, help="intentos de login SSH para bloquear (por defecto 20)")
    p.add_argument("--umbral-senuelos", type=int, default=5)
    p.add_argument("--umbral-4xx", type=int, default=30)
    p.add_argument("--aplicar", action="store_true", help="escribir las reglas (sin esto solo se revisa)")
    p.add_argument("--reiniciar", action="store_true", help="reiniciar ebro-firewall si hay reglas nuevas")
    args = p.parse_args()

    with open(args.reglas, encoding="utf-8") as f:
        config = json.load(f)
    intentos = contar_intentos(args.log) if os.path.exists(args.log) else Counter()
    senuelos, errores, ataques = contar_web(args.log_web)
    lista_blanca = leer_lista_blanca(args.lista_blanca)
    bloqueadas = ya_bloqueadas(config)

    motivos = {}   # ip -> (texto, nombre de regla)
    for ip, n in intentos.items():
        if n >= args.umbral:
            motivos[ip] = (f"SSH: {n} intentos de login", NOMBRE_REGLA)
    for ip in set(senuelos) | set(errores) | set(ataques):
        razones = []
        if ataques[ip] >= 1:
            razones.append(f"{ataques[ip]} ataques claros")
        if senuelos[ip] >= args.umbral_senuelos:
            razones.append(f"{senuelos[ip]} peticiones a señuelos")
        if errores[ip] >= args.umbral_4xx:
            razones.append(f"{errores[ip]} errores 4xx")
        if razones and ip not in motivos:
            motivos[ip] = ("web: " + ", ".join(razones), NOMBRE_REGLA_WEB)

    candidatas = sorted(ip for ip in motivos if ip not in bloqueadas and not protegida(ip, lista_blanca))

    print(f"IPs con login SSH: {len(intentos)} · IPs web: {len(set(senuelos) | set(errores) | set(ataques))} · ya bloqueadas: {len(bloqueadas)}")
    for ip in candidatas:
        print(f"  {ip:<40} {motivos[ip][0]}")
    if not candidatas:
        print("Sin IPs nuevas que bloquear.")
        return 0
    if not args.aplicar:
        print("Modo revisión: no se ha cambiado nada. Usa --aplicar para bloquear.")
        return 0

    for ip in candidatas:
        config["reglas"].append({"nombre": motivos[ip][1], "origen": ip, "accion": "bloquear"})
    guardar(args.reglas, config)
    print(f"Añadidas {len(candidatas)} reglas de bloqueo a {args.reglas}")

    if args.reiniciar:
        subprocess.run(["systemctl", "restart", "ebro-firewall"], check=True)
        print("Motor reiniciado con las reglas nuevas.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
