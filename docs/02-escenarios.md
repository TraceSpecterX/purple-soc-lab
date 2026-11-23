# ⚔️ Escenarios de ataque y detección (antes / después)

El núcleo del proyecto: para cada ataque, se mide **qué detecta cada capa** (Wazuh y el firewall propio), se aplica **una mejora**, y se repite la prueba para comparar el **antes y el después**. La idea de fondo que recorre todos los escenarios: **detectar no es lo mismo que prevenir**, y cada capa cubre lo que la otra no ve.

| Capa | Qué aporta |
|---|---|
| **Wazuh (SIEM)** | *Detecta* — genera alertas, pero no frena el ataque |
| **Firewall propio** | *Previene* — bloquea el tráfico, pero hay que integrarlo en Wazuh para que deje rastro en el SOC |
| **Hardening** | *Elimina* — quita la vía de ataque de raíz (pero entonces no hay nada que alertar) |

---

## 1 · Reverse shell

**Ataque:** la inyección de comandos de `estado.php` descarga una *reverse shell* de PHP desde Kali y la ejecuta. La shell conecta de vuelta a `10.50.0.31:2121`.

**Mejora:** una regla de salida (`egress-revshell`) en el firewall bloquea las conexiones del portal (`10.50.0.20`) hacia Kali por ese puerto.

| | Firewall parado (antes) | Firewall activo (después) |
|---|---|---|
| Shell en Kali | ✅ recibe `uid=33(www-data)` | ❌ no recibe nada |
| Registro del firewall | — | 9 intentos `bloquear` (SYN reintentados) |
| **Resultado** | Atacante dentro | **Bloqueado en 2 s**, 0 falsas alarmas |

El `wget` del payload (puerto 8000) sigue funcionando y el portal sigue accesible: el bloqueo es **selectivo**, solo mata el canal de la shell.

---

## 2 · Fuerza bruta SSH

**Ataque:** Hydra desde Kali contra las 6 cuentas `ebro_*` con las 2.000 primeras contraseñas de `rockyou`. La cuenta `ebro_qa` tiene una contraseña de la lista, así que el acierto llega al intento 10.000.

**Mejora:** hardening de `sshd` → **solo clave pública**, sin autenticación por contraseña.

| | Contraseña activa (antes) | Solo clave pública (después) |
|---|---|---|
| Credencial encontrada | `ebro_qa` (acierto) | Ninguna |
| Intentos de contraseña | 10.000 | 0 |
| Tiempo de Hydra | ≈ 2 h 23 min | 0,32 s (`sshd` rechaza de entrada) |
| Entrada manual con contraseña | ✅ Sí | ❌ `Permission denied (publickey)` |

> **Lección (y matiz honesto):** la mejora **elimina** el ataque, no lo *detecta*. Sin contraseñas no hay intentos que alertar, así que el "después" no tiene alertas de fuerza bruta: no es que falle la detección, es que ya no hay nada que detectar.

También quedaron dos aprendizajes de rigor: una config de `sshd` puede **no tener efecto** si otro archivo se lee antes (`50-cloud-init.conf` ganaba hasta renombrar la mejora a `10-ebro-hardening.conf` y verificar con `sshd -T`), y hubo un **hueco de detección** sin resolver (el acierto de Hydra está en el journal de Ubuntu pero Wazuh no generó la alerta `5715` esperada).

---

## 3 · Persistencia por `authorized_keys`

**Ataque:** el atacante, ya con sesión como `ebro_qa`, añade su propia clave pública a `~/.ssh/authorized_keys` para volver más tarde sin la credencial inicial.

**Detección:** FIM con **who-data** sobre `/home`, filtrando `authorized_keys$`.
**Prevención:** `AuthorizedKeysFile /etc/ssh/authorized_keys/%u` para `ebro_qa` → las claves se leen de una ruta que controla root.

![Alerta FIM sobre authorized_keys con who-data](img/05-whodata-authorized-keys.png)

| | Sin prevención (antes) | Con `AuthorizedKeysFile` (después) |
|---|---|---|
| Escritura de la clave del atacante | ✅ Sí | ✅ Sí (el control no impide escribir) |
| **Entrada con la clave del atacante** | ✅ **Sí** | ❌ **No** (`Permission denied`) |
| Alerta FIM (regla `550`, who-data) | ✅ usuario `ebro_qa` | ✅ usuario `ebro_qa` |
| Latencia de la alerta | < 1 s | < 1 s |

> **Lección clave:** la detección **no impide** la persistencia. La alerta FIM saltó, pero la clave ya permitía entrar **12 segundos después**. Con solo detección, la puerta trasera queda abierta hasta que alguien responde. El control actúa en el *login* (no en la escritura), así que la clave sigue ahí y la alerta sigue saltando: **prevención y detección se complementan**.

---

## 4 · Extracción de información

**Ataque:** `ebro_qa` intenta leer `rrhh/empleados.csv` (no puede) y luego exfiltra un archivo a Kali por `4444/tcp`.

**Mejora:** regla de salida del firewall (puerto 4444) + integración de su log en Wazuh (regla `100122`).

| | Sin control (antes) | Firewall activo (después) |
|---|---|---|
| Lectura de `empleados.csv` | Denegada (auditd lo registra) | Denegada (auditd lo registra) |
| **Exfiltración del archivo** | ✅ Completa | ❌ **Bloqueada**: 0 bytes en Kali |
| Registro del firewall | parado | 10 paquetes `bloquear` a `tcp/4444` |
| Alerta Wazuh | `100121` (acceso denegado) | `100121` + `100122` (tras integrar el firewall) |

> **Lección clave:** **el firewall vio lo que ninguna otra capa vio.** Auditd no tenía regla sobre el archivo exfiltrado y Wazuh no leía el `firewall.log`. Solo el control de salida dejó rastro de la extracción. Y un detalle importante de método: validar una regla con `wazuh-logtest` **no basta** — la primera comprobación real no dio alerta hasta añadir el `<localfile>` del firewall y generar un intento nuevo.

---

## 5 · Puerto 80: ataques web desde Kali

**Ataque:** los tres GET del portal (LFI, path traversal y XSS reflejado) lanzados desde Kali.
**Mejora:** el motor de firewall en la cadena `INPUT` bloquea el HTTP de Kali hacia el portal, y la regla `100123` avisa del bloqueo en Wazuh.

| | Sin firewall (antes) | Firewall en `INPUT` (después) |
|---|---|---|
| LFI a `/etc/passwd` | `200`, contiene `root:x:0:0` | `000` (sin respuesta) |
| Path traversal | `200`, 194 bytes | `000` |
| XSS reflejado | `200`, `<script>` reflejado | `000` |
| Peticiones en el log de Apache | 4 | 0 nuevas |
| Alertas web `100130`-`100135` | 4 | 0 |
| Bloqueos en `firewall.log` | 0 (motor parado) | 21 |

![Bloqueos del puerto 80 en firewall.log](img/08-p80-despues-firewall.png)

> **Lección clave:** cuando el firewall previene, **Wazuh ya no tiene nada que detectar** (el ataque no llega a Apache). El firewall lo registra, pero sin integración el SOC no se entera. La regla `100123` cierra ese hueco: convierte un bloqueo del firewall en una alerta visible en el SIEM.

---

## El dashboard de la fase

Todo lo anterior se consolidó en un dashboard de Wazuh que filtra por las reglas propias del escenario (sin el ruido de administración):

![Dashboard de escenarios en Wazuh](img/08-dashboard-fase8.png)

![Tabla de alertas filtrada por regla (antes / después)](img/08-tabla-filtrada.png)

## Conclusión

Los cinco escenarios cuentan la misma historia desde ángulos distintos: **ninguna capa basta por sí sola.** El SIEM ve pero no frena; el firewall frena pero necesita que lo integren para dejar rastro; el hardening elimina la vía pero deja al SOC sin nada que observar. La defensa real está en **combinarlas** y en **medir** qué ve cada una antes y después de cada mejora.
