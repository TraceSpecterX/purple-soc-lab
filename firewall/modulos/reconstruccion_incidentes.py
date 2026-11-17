#!/usr/bin/env python3
"""
reconstruccion_incidentes.py — Cronología de un incidente.

Mezcla, ordenada por tiempo, los eventos del firewall propio (firewall.log) y las
alertas de Wazuh (alerts.json) para una IP y una ventana de fechas, y reconstruye
la línea temporal del incidente: qué pasó, cuándo, qué lo registró y si el firewall
lo bloqueó.

Opcional: si se pasa un export de tshark en JSON (--pcap), añade la referencia al
número de paquete de cada momento, cerrando el círculo evidencia ↔ captura.

Las marcas de tiempo del firewall son hora local del host; las de Wazuh vienen en
UTC. El módulo las normaliza a una zona común para ordenarlas bien (--tz, por
defecto +01:00, hora peninsular española).

Uso:
    python3 reconstruccion_incidentes.py \
        --alertas  alerts.json \
        --firewall firewall.log \
        --ip 10.50.0.31 \
        [--desde 2026-11-14] [--hasta 2026-11-14] \
        [--tz +01:00] [--pcap captura.json] [--salida cronologia.md]
"""
import argparse
import json
import sys
from datetime import datetime, timedelta, timezone


def parse_tz(s):
    """'+01:00' / '-0500' / 'Z' -> timezone."""
    s = (s or "+00:00").strip()
    if s in ("Z", "z", "UTC"):
        return timezone.utc
    signo = 1 if s[0] == "+" else -1
    cuerpo = s[1:].replace(":", "")
    h, m = int(cuerpo[:2]), int(cuerpo[2:4] or 0)
    return timezone(signo * timedelta(hours=h, minutes=m))


def a_utc(ts, tz_local):
    """Convierte una marca ISO (con o sin offset) a datetime en UTC."""
    if not ts:
        return None
    s = ts.replace("Z", "+00:00")
    # '+0000' -> '+00:00' (fromisoformat exige los dos puntos)
    if len(s) >= 5 and s[-5] in "+-" and s[-3] != ":":
        s = s[:-2] + ":" + s[-2:]
    try:
        dt = datetime.fromisoformat(s)
    except ValueError:
        return None
    if dt.tzinfo is None:          # firewall: hora local sin offset
        dt = dt.replace(tzinfo=tz_local)
    return dt.astimezone(timezone.utc)


def en_ventana(dt, desde, hasta):
    if dt is None:
        return False
    d = dt.date().isoformat()
    if desde and d < desde:
        return False
    if hasta and d > hasta:
        return False
    return True


def eventos_firewall(ruta, ip, tz_local, desde, hasta):
    eventos = []
    if not ruta:
        return eventos
    try:
        f = open(ruta, encoding="utf-8", errors="replace")
    except FileNotFoundError:
        return eventos
    with f:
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
            dt = a_utc(e.get("hora", ""), tz_local)
            if not en_ventana(dt, desde, hasta):
                continue
            proto = e.get("protocolo") or "?"
            pto = e.get("puerto_destino")
            destino = f"{proto}/{pto}" if pto else proto
            verbo = "BLOQUEÓ" if e.get("accion") == "bloquear" else "permitió"
            texto = f"FIREWALL · {verbo} {e.get('origen')} → {e.get('destino')} ({destino})"
            eventos.append((dt, "firewall", texto))
    return eventos


def eventos_wazuh(ruta, ip, agente, tz_local, desde, hasta):
    eventos = []
    with open(ruta, encoding="utf-8", errors="replace") as f:
        for linea in f:
            linea = linea.strip()
            if not linea:
                continue
            try:
                a = json.loads(linea)
            except json.JSONDecodeError:
                continue
            srcip = (a.get("data") or {}).get("srcip")
            nombre_agente = (a.get("agent") or {}).get("name")
            if srcip is not None:
                if srcip != ip:              # alerta de red de otra IP
                    continue
            else:
                # alerta local (sin IP): solo si es del agente objetivo
                if agente and nombre_agente != agente:
                    continue
            dt = a_utc(a.get("timestamp", ""), tz_local)
            if not en_ventana(dt, desde, hasta):
                continue
            r = a.get("rule") or {}
            texto = f"WAZUH · regla {r.get('id','?')} (nivel {r.get('level','?')}): {r.get('description','').strip()}"
            eventos.append((dt, "wazuh", texto))
    return eventos


def eventos_pcap(ruta, tz_local, desde, hasta):
    """Export de tshark en JSON (tshark -T json). Añade referencias de paquete.
    Es opcional: si no se pasa, la cronología se monta igual."""
    eventos = []
    if not ruta:
        return eventos
    try:
        with open(ruta, encoding="utf-8", errors="replace") as f:
            datos = json.load(f)
    except (FileNotFoundError, json.JSONDecodeError):
        print(f"[!] No pude leer el PCAP export '{ruta}', sigo sin él.", file=sys.stderr)
        return eventos
    for pkt in datos:
        capa = (pkt.get("_source") or {}).get("layers") or {}
        num = (capa.get("frame.number") or capa.get("frame", {}).get("frame.number") or ["?"])
        epoch = (capa.get("frame.time_epoch") or capa.get("frame", {}).get("frame.time_epoch"))
        if isinstance(num, list):
            num = num[0]
        if isinstance(epoch, list):
            epoch = epoch[0]
        if not epoch:
            continue
        dt = datetime.fromtimestamp(float(epoch), timezone.utc)
        if not en_ventana(dt, desde, hasta):
            continue
        eventos.append((dt, "pcap", f"PCAP · paquete nº {num}"))
    return eventos


def a_markdown(eventos, ip, tz_local):
    out = [
        f"# Cronología del incidente — atacante `{ip}`",
        "",
        f"Reconstruida a partir del firewall y de Wazuh. Horas mostradas en la zona `{tz_local}`.",
        "",
        "| Hora | Fuente | Qué ocurrió |",
        "|---|---|---|",
    ]
    for dt, fuente, texto in eventos:
        hora = dt.astimezone(tz_local).strftime("%Y-%m-%d %H:%M:%S")
        out.append(f"| {hora} | {fuente} | {texto} |")
    out.append("")
    return "\n".join(out)


def main():
    p = argparse.ArgumentParser(description="Reconstruye la cronología de un incidente.")
    p.add_argument("--alertas", required=True, help="alerts.json de Wazuh (JSON Lines)")
    p.add_argument("--firewall", help="firewall.log del motor (JSON Lines)")
    p.add_argument("--ip", required=True, help="IP del atacante")
    p.add_argument("--agente", help="nombre del agente objetivo, para los eventos locales (ej. ubuntu-victima)")
    p.add_argument("--desde", help="fecha mínima YYYY-MM-DD")
    p.add_argument("--hasta", help="fecha máxima YYYY-MM-DD")
    p.add_argument("--tz", default="+01:00", help="zona de la hora local del firewall (def. +01:00)")
    p.add_argument("--pcap", help="export de tshark en JSON (opcional)")
    p.add_argument("--salida", help="archivo .md de salida (si no, por pantalla)")
    args = p.parse_args()

    tz_local = parse_tz(args.tz)
    eventos = []
    eventos += eventos_firewall(args.firewall, args.ip, tz_local, args.desde, args.hasta)
    eventos += eventos_wazuh(args.alertas, args.ip, args.agente, tz_local, args.desde, args.hasta)
    eventos += eventos_pcap(args.pcap, tz_local, args.desde, args.hasta)
    eventos.sort(key=lambda e: e[0])

    if not eventos:
        print(f"[!] No hay eventos para {args.ip} en el rango indicado.", file=sys.stderr)

    md = a_markdown(eventos, args.ip, tz_local)
    if args.salida:
        with open(args.salida, "w", encoding="utf-8") as f:
            f.write(md)
        print(f"[+] Cronología escrita en {args.salida} ({len(eventos)} eventos).")
    else:
        print(md)


if __name__ == "__main__":
    main()
