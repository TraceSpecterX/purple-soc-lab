# Cronología del incidente — atacante `10.50.0.31`

Reconstruida a partir del firewall y de Wazuh. Horas mostradas en la zona `UTC+01:00`.

| Hora | Fuente | Qué ocurrió |
|---|---|---|
| 2026-11-14 20:21:40 | wazuh | WAZUH · regla 100134 (nivel 10): Ebro Games: escaneo de directorios: 10 errores 4xx desde 10.50.0.31 |
| 2026-11-14 20:21:45 | wazuh | WAZUH · regla 31151 (nivel 10): Multiple web server 400 error codes from same source ip |
| 2026-11-14 20:21:46 | wazuh | WAZUH · regla 31101 (nivel 5): Web server 400 error code. |
| 2026-11-14 20:21:55 | firewall | FIREWALL · permitió 10.50.0.31 → 10.50.0.20 (tcp/80) |
| 2026-11-14 20:22:10 | firewall | FIREWALL · permitió 10.50.0.31 → 10.50.0.20 (tcp/80) |
| 2026-11-14 20:24:10 | wazuh | WAZUH · regla 31122 (nivel 5): Web server 500 error code. |
| 2026-11-14 20:25:02 | wazuh | WAZUH · regla 100130 (nivel 10): Ebro Games: LFI / path traversal en /descargar.php?file=../../../../etc/passwd (origen 10.50.0.31) |
| 2026-11-14 20:25:40 | firewall | FIREWALL · BLOQUEÓ 10.50.0.20 → 10.50.0.31 (tcp/4444) |
| 2026-11-14 20:26:02 | firewall | FIREWALL · BLOQUEÓ 10.50.0.20 → 10.50.0.31 (tcp/4444) |
| 2026-11-14 20:26:40 | wazuh | WAZUH · regla 100135 (nivel 13): Ebro Games: XSS reflejado en /index.php?page=noticias.php&q=<script> (origen 10.50.0.31) |
| 2026-11-14 20:27:15 | wazuh | WAZUH · regla 100132 (nivel 12): Ebro Games: inyeccion de comandos en estado del servidor (origen 10.50.0.31) |
| 2026-11-14 20:31:18 | firewall | FIREWALL · permitió 10.50.0.20 → 10.50.0.31 (tcp/9001) |
| 2026-11-14 20:54:20 | wazuh | WAZUH · regla 100120 (nivel 7): Ebro Games: acceso denegado a /proc/1/environ (auid 1000, euid 1000, /usr/bin/systemctl) |
| 2026-11-14 20:54:21 | wazuh | WAZUH · regla 100121 (nivel 10): Ebro Games: 5 accesos denegados en 2 minutos desde la misma sesion (auid 1000): posible busqueda de datos |
