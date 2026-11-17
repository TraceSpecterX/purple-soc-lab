# 🧪 Módulos de análisis

Dos herramientas en Python que **analizan las evidencias** del laboratorio (alertas de Wazuh + registro del firewall + PCAP) para automatizar el trabajo de medición purple. Se ejecutan sobre los datos reales de cualquier escenario: el **pentest desde Kali** o el **honeypot de AWS**.

> No son "la Kali" ni "el honeypot": son el **código que procesa** lo que esos ataques generan.

| Módulo | Qué hace |
|---|---|
| `evaluacion_detecciones.py` | Construye la **matriz purple** automáticamente: por cada técnica, qué vio Wazuh (regla y nivel) y qué hizo el firewall (registrar / bloquear egress). |
| `reconstruccion_incidentes.py` | Reconstruye la **cronología del incidente** mezclando por tiempo el firewall y Wazuh (y, opcional, referencias del PCAP). |

## Formatos de entrada

- **`alerts.json`** — una alerta de Wazuh por línea (JSON Lines), tal cual `/var/ossec/logs/alerts/alerts.json`.
- **`firewall.log`** — una decisión por línea (JSON Lines) del motor del firewall (`../firewall.py`).
- **PCAP (opcional)** — un export de `tshark -T json`. Si no se pasa, la cronología se monta igual.

## Uso

**Matriz de detección (purple):**
```bash
python3 evaluacion_detecciones.py \
    --alertas  alerts.json \
    --firewall firewall.log \
    --ip 10.50.0.31 \
    --agente ubuntu-victima \
    --desde 2026-11-14 --hasta 2026-11-14 \
    --salida matriz-purple.md
```

**Cronología del incidente:**
```bash
python3 reconstruccion_incidentes.py \
    --alertas  alerts.json \
    --firewall firewall.log \
    --ip 10.50.0.31 \
    --agente ubuntu-victima \
    --desde 2026-11-14 --hasta 2026-11-14 \
    --salida cronologia.md
    # opcional:  --pcap captura.json   (export de tshark)
```

`--ip` filtra el ataque de red; `--agente` recoge además las técnicas **locales** (enumeración, etc.) que no llevan IP pero ocurren en el host objetivo. Las horas del firewall son locales y las de Wazuh UTC: el módulo las normaliza (`--tz`, por defecto `+01:00`).

## Ejemplos

En [`ejemplos/`](ejemplos/) hay un `alerts.json` y un `firewall.log` de muestra y sus salidas ([`matriz-purple.md`](ejemplos/matriz-purple.md), [`cronologia.md`](ejemplos/cronologia.md)), para ver el resultado sin montar nada.

## Tests

```bash
python3 -m pytest test_modulos.py -v
```

## Notas de honestidad (importante)

- La columna **Firewall** dice **"registró"** cuando el motor vio el tráfico pero no lo bloqueó (caso de los ataques web: el bloqueo lo hace la aplicación/Wazuh, no el firewall de host). Solo dice **"bloqueó"** donde de verdad cortó tráfico (egress de la reverse shell).
- Un **egress bloqueado por el firewall que Wazuh no alertó** aparece como fila propia (**"⚠️ Solo firewall"**): muestra dónde una capa cazó lo que la otra no.
- El veredicto de detección es automático (hay alerta → ✅). Matices como *"parcial"* (p. ej. la SQLi por POST, que solo deja el rastro de los 500) se afinan a mano sobre la matriz generada.

## Mapa de reglas

La correspondencia regla de Wazuh → técnica (MITRE/OWASP) vive en `MAPA_REGLAS`, dentro de `evaluacion_detecciones.py`, y se puede ampliar sin tocar el código con `--mapa mapa-reglas.json`.
