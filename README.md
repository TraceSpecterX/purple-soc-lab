<p align="center">
  <img src="assets/banner.png" alt="Ebro Games — Home SOC Lab" width="300">
</p>

<h1 align="center">🛡️ Ebro Games — Home SOC Lab</h1>

<p align="center">
  <img src="https://img.shields.io/badge/Estado-Completado-00c48a?style=flat-square">
  <img src="https://img.shields.io/badge/Licencia-MIT-ff2bd6?style=flat-square">
  <img src="https://img.shields.io/badge/Plataforma-VirtualBox%20%7C%20AWS-2b90d9?style=flat-square">
  <img src="https://img.shields.io/badge/SIEM-Wazuh-00eaff?style=flat-square">
  <img src="https://img.shields.io/badge/Firewall-Python-ffd43b?style=flat-square">
</p>

> Laboratorio de ciberseguridad **purple team** construido desde cero sobre un escenario de empresa ficticia —**Ebro Games**, un estudio de videojuegos—. Reúne monitorización con **Wazuh**, un **firewall de host propio escrito en Python**, un **honeypot expuesto a internet en AWS** y un **pentest documentado** con matriz de detección.

![Arquitectura del laboratorio](diagrams/arquitectura-soclab.png)

---

## 📑 Tabla de contenidos

- [Resumen ejecutivo](#-resumen-ejecutivo)
- [Objetivos](#-objetivos)
- [Componentes del laboratorio](#️-componentes-del-laboratorio)
- [Arquitectura](#️-arquitectura)
- [Stack y tecnologías](#️-stack-y-tecnologías)
- [Las piezas del lab](#-las-piezas-del-lab)
- [Pentest purple team](#️-pentest-purple-team)
- [Skills practicadas](#-skills-practicadas)
- [Documentación e informes](#-documentación-e-informes)
- [Alcance y uso autorizado](#️-alcance-y-uso-autorizado)
- [Contacto](#-contacto)

---

## 📌 Resumen ejecutivo

Proyecto personal de ciberseguridad. Simula la protección de los activos críticos de un estudio de videojuegos (código fuente, un lanzamiento no anunciado y los datos de sus empleados) y mide, técnica por técnica, qué es capaz de **detectar** la defensa frente a un ataque real.

> **🛠️ Herramientas:** Wazuh · auditd · Python · NFQUEUE · Scapy · iptables · Cowrie · nginx · AWS (EC2 / S3 / IAM / SSM) · nmap · gobuster · sqlmap · Burp Suite · linPEAS
>
> **🎯 Conceptos:** SIEM · detección basada en reglas · FIM con who-data · correlación de eventos · firewall de host · honeypots · MITRE ATT&CK · OWASP Top 10 · CVSS · purple teaming

## 🎯 Objetivos

- Construir un **SOC doméstico funcional** con Wazuh como SIEM.
- Desarrollar un **motor de firewall propio en Python** (decisión + bloqueo) en lugar de depender solo de herramientas de terceros.
- Desplegar un **honeypot real en AWS** y analizar el tráfico de atacantes.
- Ejecutar un **pentest purple team** y construir una **matriz de detección** (ataque ↔ defensa).

## 🖥️ Componentes del laboratorio

| Máquina | Rol | IP | Plataforma |
|---|---|---|---|
| **Kali Linux** | Atacante | `10.50.0.31` | VirtualBox |
| **Ubuntu-víctima** | Portal web + firewall propio + agente Wazuh | `10.50.0.20` | VirtualBox |
| **Wazuh** | SIEM (manager + dashboard) | `10.50.0.10` | OVA oficial |
| **Honeypot** | Cowrie (SSH) + web señuelo | AWS EC2 · `eu-north-1` | Nube |

## 🗺️ Arquitectura

El laboratorio se divide en dos zonas: una **red aislada** (`10.50.0.0/24`) donde ocurre el ejercicio controlado, y un **honeypot separado en AWS** expuesto a internet. El tráfico del atacante pasa por el firewall propio en la víctima (NFQUEUE), y toda la telemetría se centraliza en Wazuh. _(Ver diagrama arriba.)_

## 🛠️ Stack y tecnologías

- **Defensa:** Wazuh 4.x · auditd · reglas propias · FIM con who-data
- **Firewall propio:** Python · NetfilterQueue (NFQUEUE) · Scapy · iptables
- **Honeypot:** Cowrie · nginx · AWS EC2 / S3 / IAM / SSM
- **Ofensiva:** nmap · gobuster · sqlmap · Burp Suite · netcat · linPEAS
- **Infra:** VirtualBox · Ubuntu Server · Kali Linux

## 🧩 Las piezas del lab

### 🔥 Firewall propio en Python
Motor de decisión que intercepta el tráfico vía **NFQUEUE** y bloquea según reglas (`reglas.json`), con su propio banner y estadísticas en vivo. Incluye un auto-bloqueo que reacciona a la actividad del honeypot.
➡️ Código y funcionamiento en [`firewall/`](firewall/).

### 🚨 Detección con Wazuh
Reglas propias para cazar las técnicas del escenario: ataques web, bloqueos del firewall, accesos a datos sensibles, persistencia (FIM) y actividad del honeypot. Validadas con `wazuh-logtest` y en vivo.
➡️ Reglas y capturas del dashboard en [`wazuh/`](wazuh/).

### 🎯 Portal web vulnerable (el objetivo)
El portal corporativo ficticio, deliberadamente vulnerable (SQLi, command injection, path traversal, LFI y XSS), al estilo de un DVWA pero con un escenario propio.
➡️ Código y vulnerabilidades en [`portal/`](portal/).

### 🍯 Honeypot en AWS
Honeypot Cowrie (SSH) + web señuelo, **expuesto a internet 2 semanas**. Casi 700 IPs atacando por SSH y más de 10.000 peticiones web hostiles, todas automatizadas. Se publican únicamente **estadísticas agregadas**.
➡️ Estadísticas y análisis en [`honeypot/`](honeypot/).

## ⚔️ Pentest purple team

Auditoría de caja gris del portal, con cada técnica mapeada a **MITRE ATT&CK**, **OWASP Top 10:2025** y **CVSS 3.1**, y cruzada con la detección de la defensa.

| # | Técnica | OWASP | Severidad | ¿Detectado? |
|---|---|---|---|---|
| H-02 | Inyección SQL (login) | A05 | 🔴 Crítico | ⚠️ Parcial |
| H-04 | Inyección de comandos | A05 | 🟠 Alto | ✅ |
| H-05 | Path traversal / LFI | A01 | 🟠 Alto | ✅ |
| H-06 | XSS reflejado | A05 | 🟡 Medio | ✅ |
| H-09 | Exposición de datos sensibles | A01 | 🟠 Alto | ❌ |

➡️ Informe completo (ejecutivo + técnico + anexos con evidencias) en [`informes/`](informes/).

## 🧠 Skills practicadas

- **Despliegue y operación de un SIEM** (Wazuh): reglas propias, FIM con who-data, correlación.
- **Desarrollo de tooling defensivo** en Python: motor de firewall con NFQUEUE.
- **Detección de ataques web**: SQLi, command injection, LFI, path traversal y XSS.
- **Threat hunting y respuesta**: triaje de alertas y matriz de detección ataque ↔ defensa.
- **Honeypots y análisis de tráfico** de atacantes en la nube (AWS).
- **Pentest purple team**: explotación + mapeo a MITRE ATT&CK / OWASP / CVSS.
- **Hardening y troubleshooting** de sistemas Linux.

## 📑 Documentación e informes

- 📄 **[Informe de auditoría](informes/Informe_Pentest_Ebro_Games.pdf)** — un único documento con la parte ejecutiva para dirección, la parte técnica (hallazgos H-01…H-09 con CVSS, OWASP Top 10:2025 y MITRE ATT&CK) y la cadena de ataque con capturas.
- 📂 **Documentación de fases** — montaje del lab, escenarios de ataque y detección.

## ⚠️ Alcance y uso autorizado

Todo el entorno es un **laboratorio aislado y de mi propiedad**, montado con fines educativos. Ebro Games, sus empleados y sus datos son **ficticios**. Las técnicas ofensivas se ejecutaron únicamente sobre máquinas propias y dentro del alcance acordado.

## 📫 Contacto

**Michael Carcellé** · TraceSpecterX

- 🐙 GitHub: [@TraceSpecterX](https://github.com/TraceSpecterX)
- 💼 LinkedIn: [Michael Carcellé](https://www.linkedin.com/in/michael-carcell%C3%A9-844823347/)

---

<p align="center"><sub>Proyecto personal de ciberseguridad · Ebro Games — Home SOC Lab</sub></p>
