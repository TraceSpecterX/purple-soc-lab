# 🍯 Honeypot en AWS

Un honeypot **expuesto a internet** en AWS, aislado por completo del laboratorio. Registra intentos **reales** de ataque: fuerza bruta por SSH y escaneo/explotación web. Es la pieza que demuestra, con tráfico de verdad, el tipo de ruido hostil que recibe cualquier máquina en cuanto asoma a internet.

> ⚠️ Solo se publican **estadísticas agregadas**. No aparece ninguna IP de atacante individual ni ningún dato de la cuenta de AWS.

![Actividad diaria capturada](img/honeypot-actividad.png)

## Arquitectura

- **Cowrie** (honeypot SSH) escucha en el 2222; `iptables` redirige el puerto **22 → 2222**. Acepta casi cualquier credencial por diseño, para observar qué hace el atacante una vez "dentro".
- **Web señuelo** (nginx, HTML estático): una copia del portal de Ebro Games **sin PHP** (no ejecuta nada), con logins falsos en `/admin`, `/wp-login.php`, `/phpmyadmin` y una intranet que siempre falla.
- **Aislamiento:** VPC propia (`10.60.0.0/16`), administración solo por **SSM Session Manager** (ningún puerto de gestión abierto), y los logs se suben a **S3** cada 5 minutos para que la VM Wazuh los lea sin tocar el honeypot.
- **Defensa propia:** el mismo motor de firewall en Python del lab corre aquí y **auto-bloquea** por NFQUEUE las IPs que superan un umbral de intentos.

**Exposición:** del **8 al 22 de noviembre de 2026** (≈14 días). Hubo una parada de la instancia del **18 al 19** (mantenimiento de AWS), reflejada en el gráfico.

---

## 🔐 SSH (Cowrie)

| Métrica | Valor |
|---|---|
| Sesiones únicas | **1.781** |
| IPs únicas | **696** |
| Intentos de login | **635** |
| Eventos totales | 8.547 |

**Casi todo era fuerza bruta a `root`.** La inmensa mayoría de los atacantes son **bots**: el cliente SSH más visto fue `SSH-2.0-Go` (680), seguido de escáneres de internet (`ZGrab`, `OpenSSH-keyscan`).

**Top usuarios probados**

| Usuario | Intentos |
|---|---|
| `root` | 535 |
| `user` | 5 |
| `user1` | 5 |
| `pi` | 4 |
| `ubuntu` | 4 |

**Top contraseñas probadas**

| Contraseña | Intentos |
|---|---|
| `123456` | 19 |
| *(vacía)* | 15 |
| `ubuntu` | 8 |
| `111111` | 7 |
| `password` | 6 |
| `root` | 5 |

**Qué ejecutaban al entrar** — más allá del reconocimiento (`uname`), aparecen cargas de botnets reales:

| Comando | Qué es |
|---|---|
| `echo -e "\x6F\x6B"` (×413) | Comprueba si hay una shell real ("ok") |
| `uname -s -v -n -r -m` (×150) | Fingerprinting del sistema |
| `ps \| grep '[Mm]iner'` | Busca mineros de criptomonedas rivales |
| `ls ~/.local/share/TelegramDesktop/tdata` | **Robo de sesiones de Telegram** |
| `/ip cloud print` | Payload específico de routers **MikroTik** |
| `locate D877F783D5D3EF8C` | Marcador de la botnet **Outlaw** |

> No se registró **ninguna descarga de malware**: los bots se quedaron en la fase de reconocimiento, sin llegar a desplegar la segunda etapa.

---

## 🌐 Web (nginx)

| Métrica | Valor |
|---|---|
| Peticiones totales | **10.214** |
| IPs únicas | **1.279** |
| Respuestas `404` | 7.683 (escaneo a ciegas) |

**Buscaban secretos y paneles conocidos**, no el contenido real del sitio:

| Ruta | Peticiones | Qué buscaban |
|---|---|---|
| `/admin` | 479 | Panel de administración |
| `/.env` | 152 | Credenciales y secretos de aplicaciones |
| `/wp-login.php` | 68 | Login de WordPress |
| `/.git/config` | 64 | Repositorio de código expuesto |
| `/developmentserver/metadatauploader` | 27 | Exploit de SAP |

Incluso cayeron **exploits clásicos** contra los señuelos: un **SQLi** (`' OR '1'='1' -- -`), un **LFI** (`ajax_path=/etc/passwd`) y el RCE de **ThinkPHP** (`invokefunction`). Entre los escáneres identificados: **Censys**, **zgrab**, **Infrawatch** y el crawler de **Nokia**.

---

## 🚨 Detección en Wazuh

Los logs de Cowrie (`cowrie.json`) y de nginx (`ebro-access.log`) llegan al manager por S3 y los cazan **reglas propias**:

| IDs | Qué detectan |
|---|---|
| `100200`-`100203` | Conexión SSH, login fallido, **fuerza bruta** (10 fallos en 2 min) y login aceptado |
| `100210`-`100214` | Credenciales en un login señuelo, acceso a la carpeta confidencial, rutas señuelo, `robots.txt` y fuerza bruta web |

Durante la exposición, estas reglas generaron **647 alertas** en el SIEM:

![Alertas del honeypot a lo largo del tiempo](img/wazuh-honeypot-timeline.png)

![Reglas del honeypot disparándose](img/wazuh-honeypot-reglas.png)

> **Un hallazgo de afinado:** la regla de fuerza bruta SSH (`100202`, 10 fallos en 2 minutos) **no llegó a dispararse ni una vez**. El motivo es interesante: Cowrie **acepta casi cualquier credencial por diseño**, así que apenas genera "logins fallidos" que contar. La fuerza bruta se ve igual en el volumen de conexiones (`100200`). Es un buen recordatorio de que una regla pensada para un servicio real no encaja tal cual sobre un honeypot permisivo: hay que afinarla al comportamiento de la fuente.

## Conclusión

En apenas dos semanas, una máquina sin anunciar en ningún sitio recibió **casi 700 IPs distintas atacando por SSH** y **más de 10.000 peticiones web hostiles**, en su totalidad automatizadas. Es la demostración práctica de por qué exponer un servicio a internet sin endurecer equivale a ser escaneado y atacado en cuestión de horas.

> Los ficheros de configuración (`config/`) van con los datos sensibles **redactados** (número de cuenta de AWS y nombre del bucket).
