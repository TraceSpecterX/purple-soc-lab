# 🗺️ Arquitectura del laboratorio

Cómo está montado el lab: las máquinas, las redes y las decisiones de aislamiento que hacen que el entorno sea seguro para practicar ataques reales.

![Arquitectura del laboratorio](../diagrams/arquitectura-soclab.png)

## Host

| Elemento | Valor |
|---|---|
| Sistema | Windows 11 |
| CPU | AMD Ryzen AI 7 350 (8 núcleos / 16 hilos) |
| RAM | 32 GB |
| Hipervisor | **VirtualBox** (sin Hyper-V/WSL2 para no degradar el rendimiento) |

## Máquinas virtuales

| VM | Sistema | RAM / vCPU | Rol |
|---|---|---|---|
| **Wazuh** | Amazon Linux 2023 (OVA oficial Wazuh 4.x) | 8 GB / 4 | SIEM y servidor de hora |
| **Ubuntu-víctima** | Ubuntu Server 24.04 LTS | 2 GB / 1 | Servidor de la empresa (portal + firewall + agente) |
| **Kali** | Kali Linux | 4 GB / 4 | Atacante (actividad controlada) |

## Redes

| Red | Tipo VirtualBox | Rango | Uso |
|---|---|---|---|
| **SOC-LAB** | Red interna | `10.50.0.0/24` | Tráfico entre las tres VMs. **Sin puerta de enlace ni IPv6.** |
| Host-Only | Adaptador solo anfitrión | `192.168.56.0/24` | Solo Wazuh: SSH y dashboard desde Windows. |
| NAT | NAT | `10.0.2.0/24` | Temporal, solo para instalar paquetes. |

### Direccionamiento

| VM | Interfaz | IP |
|---|---|---|
| Wazuh | SOC-LAB | `10.50.0.10/24` (fija) |
| Wazuh | Host-Only | `192.168.56.103` (DHCP) |
| Ubuntu-víctima | SOC-LAB | `10.50.0.20/24` (fija) |
| Kali | SOC-LAB | `10.50.0.31/24` (fija) |

> En Wazuh, el orden de adaptadores de VirtualBox no coincide con el de interfaces de Linux, así que cada una se identifica **por su MAC**, nunca por el nombre (`eth0`/`eth1`).

## Decisiones de aislamiento

Estas decisiones son las que convierten el entorno en un campo de pruebas seguro:

- **Kali no alcanza la red Host-Only** → no puede llegar al dashboard de Wazuh ni al host Windows.
- **Wazuh no enruta** entre Host-Only y SOC-LAB (`net.ipv4.ip_forward = 0`).
- **NAT solo cuando hace falta** → se desconecta antes de cualquier escenario de ataque para que no haya rutas de salida alternativas.
- **IPv6 desactivado en SOC-LAB** → el motor de firewall propio filtra IPv4; sin IPv6 no hay un camino que se escape del control.
- **Hora normalizada** → Wazuh en UTC; Ubuntu y Kali en `Europe/Madrid`. Los logs llevan el desfase (`+02:00`), así que la cronología se reconstruye en UTC sin ambigüedad. Esto es clave para cruzar eventos entre las tres máquinas.
