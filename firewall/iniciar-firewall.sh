#!/bin/bash
# Arranca el firewall de host de Ebro Games.
#
# En un laboratorio aislado (sin Internet) no se usa iptables-persistent:
# este script deja la regla lista y lanza el motor en un solo paso, sin
# duplicar la regla aunque se ejecute varias veces.
#
# Uso:  sudo ./iniciar-firewall.sh

# Entrada ICMP: TODO el ICMP pasa por el motor, venga de la IP que venga (cola 0).
# Remediación fase 10: antes estaba fijado a -s 10.50.0.30 y un atacante con otra IP
# lo evitaba. Ahora el filtrado lo decide el motor por reglas.json, no la IP de origen.
REGLA_ENTRADA="-p icmp -j NFQUEUE --queue-num 0 --queue-bypass"

# Entrada HTTP: TODO el tráfico al puerto 80 (cualquier origen) pasa por el motor.
# El motor acepta por defecto y bloquea 10.50.0.30 según reglas.json; el resto se registra.
REGLA_WEB="-p tcp --dport 80 -j NFQUEUE --queue-num 0 --queue-bypass"

# Salida: las conexiones TCP del portal hacia Kali en el puerto 2121 (reverse shell)
# también pasan por el motor (cola 0), que decide según reglas.json
REGLA_SALIDA="-p tcp --dport 2121 -j NFQUEUE --queue-num 0 --queue-bypass"

# Salida de exfiltración: 4444/tcp hacia Kali (regla exfil-ubuntu-kali de reglas.json)
REGLA_EXFIL="-p tcp --dport 4444 -j NFQUEUE --queue-num 0 --queue-bypass"

# Quita copias previas de las reglas si existen (ignora el error si no están)
iptables -D INPUT  $REGLA_ENTRADA 2>/dev/null
iptables -D INPUT  $REGLA_WEB 2>/dev/null
iptables -D OUTPUT $REGLA_SALIDA  2>/dev/null
iptables -D OUTPUT $REGLA_EXFIL 2>/dev/null

# Añade las reglas limpias
iptables -I INPUT  $REGLA_ENTRADA
iptables -I INPUT  $REGLA_WEB
iptables -I OUTPUT $REGLA_SALIDA
iptables -I OUTPUT $REGLA_EXFIL

# Arranca el motor de decisión
python3 firewall.py
