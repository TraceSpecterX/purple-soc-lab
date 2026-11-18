# 🔥 Firewall de host propio (Python + NFQUEUE)

Firewall de host escrito desde cero en Python, para entender de verdad cómo decide un cortafuegos. En lugar de delegarlo todo en `iptables`, aquí `iptables` solo desvía el tráfico a una cola (`NFQUEUE 0`) y es **el motor en Python** quien decide, paquete a paquete, si lo deja pasar o lo tira. Además lleva la cuenta y apunta cada decisión en un log que luego se cruza con Wazuh.

## En marcha

Al arrancar, saluda con su banner y se pone a decidir sobre cada paquete que entra:

![El firewall en marcha, con su banner y las decisiones en vivo](img/firewall-banner.png)

Y al cortarlo con `Ctrl+C`, cierra limpio y deja las estadísticas de la sesión:

![Estadísticas al cerrar](img/firewall-estadisticas.png)

## El motor de decisión — `decision.py`

Es la parte más pequeña y, seguramente, la más interesante. Está en su propio archivo a propósito: al quedar separada de la red, se puede **probar con tests** sin levantar nada.

La idea es sencilla. Una regla puede fijar los campos que quiera (`origen`, `destino`, `protocolo`, `puerto_destino`); los que ponga tienen que cuadrar **todos** con el paquete, y los que no ponga ni se miran. Gana la **primera regla que encaja**; si no encaja ninguna, se aplica la política por defecto.

```python
CAMPOS = ("origen", "destino", "protocolo", "puerto_destino")


def coincide(regla, paquete):
    """True si todos los campos definidos en la regla coinciden con el paquete."""
    return all(paquete.get(campo) == regla[campo] for campo in CAMPOS if campo in regla)


def decidir(paquete, config):
    """Devuelve "bloquear" o "aceptar" para el paquete según la configuración."""
    for regla in config["reglas"]:
        if coincide(regla, paquete):
            return regla["accion"]
    return config["politica_por_defecto"]
```

Son dos funciones y ahí está toda la lógica: `coincide()` compara una regla con un paquete, y `decidir()` va probando reglas en orden hasta que una encaja.

## El motor — `firewall.py`

**Lo primero: que no se caiga.** Un firewall que se muere por un `reglas.json` mal escrito deja la máquina a pelo, así que la carga va envuelta en su `try/except`:

```python
try:
    with open("reglas.json") as f:
        config = json.load(f)
except FileNotFoundError:
    print("ERROR: no encuentro reglas.json. ¿Está en esta carpeta?")
    exit(1)
except json.JSONDecodeError:
    print("ERROR: El archivo reglas.json está mal escrito")
    exit(2)
```

**El corazón del bucle: una decisión por paquete.** Se extrae del paquete lo que miran las reglas, se le pasa al motor, se aplica el veredicto **una sola vez** y se apunta en el log:

```python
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
    stats["procesados"] += 1

    # 1) Decide con el motor
    paquete = {"origen": scapy_pkt.src, "destino": scapy_pkt.dst,
               "protocolo": protocolo, "puerto_destino": puerto}
    accion = decidir(paquete, config)

    # 2) Aplica el veredicto UNA sola vez
    if accion == "bloquear":
        pkt.drop()
        stats["bloqueados"] += 1
    else:
        pkt.accept()
        stats["aceptados"] += 1

    # 3) Apunta la decisión en el log (una línea JSON)
    logging.info(json.dumps({
        "hora": datetime.now().isoformat(timespec="seconds"),
        "accion": accion, "origen": scapy_pkt.src, "destino": scapy_pkt.dst,
        "protocolo": protocolo, "puerto_destino": puerto,
    }))
```

Cada decisión queda como una línea JSON, y ese formato es justo lo que permite luego cruzarla con las alertas de Wazuh:

```json
{"hora": "2026-11-14T20:21:55", "accion": "aceptar", "origen": "10.50.0.31", "destino": "10.50.0.20", "protocolo": "tcp", "puerto_destino": 80}
```

**Y al salir, las cuentas.** Se engancha la cola y, al cortar con `Ctrl+C`, se sueltan las estadísticas y se deja todo limpio:

```python
nfq = NetfilterQueue()
nfq.bind(0, callback)
try:
    nfq.run()
except KeyboardInterrupt:
    print("\nCerrando...")
    print("--- Estadísticas ---")
    print(f"Procesados: {stats['procesados']}")
    print(f"Aceptados: {stats['aceptados']}")
    print(f"Bloqueados: {stats['bloqueados']}")
finally:
    nfq.unbind()
```

## Las reglas — `reglas.json` (datos, no código)

Está montado así a propósito: para cambiar el comportamiento se edita el JSON, **sin tocar el Python**.

```json
{
  "politica_por_defecto": "aceptar",
  "reglas": [
    { "nombre": "web-kali-portal-80", "origen": "10.50.0.30", "destino": "10.50.0.20", "protocolo": "tcp", "puerto_destino": 80, "accion": "bloquear" },
    { "nombre": "egress-revshell",    "origen": "10.50.0.20", "protocolo": "tcp", "puerto_destino": 2121, "accion": "bloquear" },
    { "nombre": "exfil-ubuntu-kali",  "origen": "10.50.0.20", "protocolo": "tcp", "puerto_destino": 4444, "accion": "bloquear" }
  ]
}
```

## Cómo se ejecuta

```bash
sudo ./iniciar-firewall.sh        # pone la regla de iptables (NFQUEUE) y lanza el motor
```

El log (`firewall.log`) se crea al ejecutar y no se versiona.

## Tests

Como la lógica de decisión está aparte, se prueba sin red:

```bash
python3 -m pytest test_decision.py -v
```

Comprueban el bloqueo por IP, el bloqueo de egress (reverse shell / exfiltración) y que el tráfico que no toca ninguna regla se acepta por defecto.

## Archivos

| Archivo | Qué es |
|---|---|
| `firewall.py` | El motor completo: banner, carga de reglas, cola NFQUEUE, decisión por paquete, log y estadísticas. |
| `decision.py` | La lógica de decisión, aislada y testeable. |
| `reglas.json` | Las reglas (datos). |
| `iniciar-firewall.sh` | Pone la regla de `iptables` y arranca el motor en un paso. |
| `test_decision.py` | Tests de la lógica de decisión. |
| `honeypot/` | El mismo motor desplegado en el honeypot de AWS, con auto-bloqueo desde los logs de Cowrie. Ver [`honeypot/README.md`](honeypot/README.md). |
