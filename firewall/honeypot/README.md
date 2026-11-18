# Motor de firewall en el honeypot (fase 9.D)

El mismo motor de `../` (`firewall.py` y `decision.py`, sin cambios) protege el honeypot de AWS.
Solo cambian los datos y se añade un generador de reglas a partir de los logs de Cowrie.

| Archivo | Qué es |
|---|---|
| `generar-bloqueos.py` | Cuenta los intentos de login por IP en `cowrie.json` y añade reglas `bloquear` al superar un umbral. Sin `--aplicar` solo revisa. |
| `reglas.json` | Reglas iniciales del honeypot: política `aceptar` y ninguna regla. |
| `lista-blanca.txt` | IPs y redes que nunca se bloquean. En el honeypot se añade la IP de casa (no se versiona). |
| `ebro-firewall.service` | Arranca el motor y envía a NFQUEUE solo las conexiones nuevas al puerto 2222, con `--queue-bypass`. |
| `ebro-bloqueos.service` / `.timer` | Modo automático: ejecuta el generador cada 15 minutos. |

En el honeypot todo se instala en `/opt/ebro-firewall/`. La configuración de Cowrie se documenta en la carpeta [`honeypot/`](../../honeypot/) del repositorio.
