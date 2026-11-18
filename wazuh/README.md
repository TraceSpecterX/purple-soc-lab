# 🚨 Detección con Wazuh

La capa defensiva del laboratorio. Wazuh (SIEM) centraliza los registros de todas las fuentes y, sobre sus decodificadores estándar, aquí se añaden **reglas propias** que ponen nombre y nivel a lo que pasa en el escenario de Ebro Games: ataques web, bloqueos del firewall, lecturas de activos sensibles, actividad en el honeypot y cambios de integridad.

## De dónde salen los eventos

```
auditd (ubuntu-victima) ─► audit.log ─┐
firewall propio ─► firewall.log ──────┤
Apache del portal ─► access.log ──────┼─► agente Wazuh ─► MANAGER ─► reglas propias ─► alertas
nginx del honeypot ─► nginx-wazuh.log ┘
FIM (syscheck, who-data) ─────────────┘
```

## Las reglas propias

Las reglas extienden las de serie de Wazuh (p. ej. `31100` para acceso web, `31164` para SQLi, `80700` para auditd) para afinar la detección al escenario. Todas llevan su **nivel** y, donde aplica, su técnica **MITRE ATT&CK**.

| Archivo | IDs | Qué detecta |
|---|---|---|
| [`reglas/local_rules-web-ebro.xml`](reglas/local_rules-web-ebro.xml) | 100130-100135 | LFI/path traversal, SQLi, inyección de comandos, reverse shell en URL, escaneo de directorios y XSS |
| [`reglas/local_rules-firewall-ebro.xml`](reglas/local_rules-firewall-ebro.xml) | 100122-100123 | Lo que **bloquea el firewall propio** (egress a 4444, HTTP desde Kali), leyendo su `firewall.log` |
| [`reglas/local_rules-ebro-games.xml`](reglas/local_rules-ebro-games.xml) | 100110-100121 | Lecturas de RR. HH. / código / lanzamiento, lectura con root, accesos denegados y la correlación de «búsqueda de datos» |
| [`reglas/local_rules-honeypot-web.xml`](reglas/local_rules-honeypot-web.xml) | 100210-100214 | Logins señuelo, acceso a la carpeta confidencial señuelo y fuerza bruta en el honeypot |

### Un par de ejemplos

Detección de **SQL injection** afinando la regla de serie (`31164`) con un patrón propio:

```xml
<rule id="100131" level="12">
  <if_sid>31164</if_sid>
  <url type="pcre2">(?i)((%27|')(\s|%20|\+)*(or|and)(\s|%20|\+)|union(\s|%20|\+)+select|(%27|')(\s|%20|\+)*(--|%2d%2d|#))</url>
  <description>Ebro Games: SQL injection en $(url) (origen $(srcip))</description>
  <mitre><id>T1190</id></mitre>
</rule>
```

Y una regla de **correlación**, que no mira un evento sino un patrón: 5 accesos denegados de la misma sesión en 2 minutos = alguien rebuscando.

```xml
<rule id="100121" level="10" frequency="5" timeframe="120">
  <if_matched_sid>100120</if_matched_sid>
  <same_field>audit.auid</same_field>
  <description>Ebro Games: 5 accesos denegados en 2 minutos desde la misma sesión (auid $(audit.auid)): posible búsqueda de datos</description>
  <mitre><id>T1083</id></mitre>
</rule>
```

## Lo que se ve en el dashboard

Las reglas en acción, capturadas en el dashboard de Wazuh durante las pruebas del escenario.

### Ataques web contra el portal

Cada tipo de ataque dispara su regla propia dentro del rango `100130-100135`.

| LFI / path traversal | SQL injection |
|---|---|
| ![LFI](img/wazuh-web-lfi.png) | ![SQLi](img/wazuh-web-sqli.png) |
| **Inyección de comandos** | **XSS** |
| ![Command injection](img/wazuh-web-cmdi.png) | ![XSS](img/wazuh-web-xss.png) |

### Bloqueos del firewall propio

![Bloqueos del firewall en Wazuh](img/wazuh-firewall.png)

Cada salida bloqueada a 4444 queda registrada por el firewall en `firewall.log` y llega al manager como alerta de **nivel 10** (regla `100122`).

### Cambios de integridad: persistencia por clave SSH

![Alerta FIM sobre authorized_keys](img/wazuh-fim.png)

![Detalle who-data del cambio](img/wazuh-fim-detalle.png)

El FIM con who-data detecta cualquier cambio en `authorized_keys`. La alerta usa la regla de serie `550` de Wazuh, y el detalle muestra quién lo hizo: el usuario `socadmin` y el proceso `/usr/bin/sed`.

### Correlación de eventos

![Correlación de eventos en Wazuh](img/wazuh-correlacion.png)

La regla de correlación `100121` (nivel 10) se activa cuando una misma sesión acumula 5 accesos denegados (`100120`, nivel 7) en 2 minutos. En la captura, la sesión toca rutas sensibles como `/proc/1/environ`, `/dev/kmsg` o `/sys/module`.

> Nota de afinado: en esta prueba, parte de esos accesos los generaron procesos de systemd y no un atacante. La regla se dispara igual, así que el siguiente paso es excluir esos procesos del auditd para reducir falsos positivos.

## Config que engancha las fuentes

Las reglas no sirven de nada si el evento no llega. Estos archivos conectan cada fuente:

| Archivo | Dónde va | Para qué |
|---|---|---|
| [`auditd/60-ebro-games.rules`](auditd/60-ebro-games.rules) | `/etc/audit/rules.d/` (ubuntu-victima) | Genera los eventos de auditd (lecturas de activos y accesos denegados) que alimentan `100110-100121` |
| [`ossec/syscheck-fim.xml`](ossec/syscheck-fim.xml) | `ossec.conf` del agente | **FIM con who-data** sobre los activos y las `authorized_keys` (detecta la persistencia por clave SSH) |
| [`ossec/localfile-firewall.xml`](ossec/localfile-firewall.xml) | `ossec.conf` del agente | Que el agente lea el `firewall.log` (JSON) del motor propio |
| [`ossec/localfile-honeypot-web.xml`](ossec/localfile-honeypot-web.xml) | `ossec.conf` del manager | Que Wazuh lea el log de nginx del honeypot |

## Instalación (resumen)

1. **Reglas** → añadir el contenido de `reglas/*.xml` al final de `/var/ossec/etc/rules/local_rules.xml` en el **manager** y reiniciar `wazuh-manager`.
2. **auditd** → cargar `60-ebro-games.rules` en `ubuntu-victima` con `sudo auditctl -R 60-ebro-games.rules` (cargar en caliente, para no borrar las reglas FIM de Wazuh).
3. **localfile / syscheck** → integrar los bloques `ossec/*.xml` en el `ossec.conf` que corresponda (agente o manager) y reiniciar el servicio.

> Las rutas y detalles finos de instalación están en los comentarios de cada archivo.
