# 🛡️ Ebro Games — Home SOC Lab

> Laboratorio de ciberseguridad **purple team** construido desde cero sobre un escenario de empresa ficticia —**Ebro Games**, un estudio de videojuegos—. Reúne monitorización con **Wazuh**, un **firewall de host propio escrito en Python**, un **honeypot expuesto a internet en AWS** y un **pentest documentado** con matriz de detección.

![Arquitectura del laboratorio](diagrams/arquitectura-soclab.png)

---

## 📌 Resumen ejecutivo

<!-- 3-4 líneas: qué es el proyecto, qué problema simula y qué demuestra. -->
Proyecto personal de ciberseguridad. Simula la protección de los activos críticos de un estudio de videojuegos (código fuente, un lanzamiento no anunciado y los datos de sus empleados) y mide, técnica por técnica, qué es capaz de **detectar** la defensa frente a un ataque real.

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

- **Defensa:** Wazuh 4.x · auditd · reglas propias
- **Firewall propio:** Python · NetfilterQueue (NFQUEUE) · Scapy · iptables
- **Honeypot:** Cowrie · nginx · AWS EC2 / S3 / IAM / SSM
- **Ofensiva:** nmap · gobuster · sqlmap · netcat · linpeas
- **Infra:** VirtualBox · Ubuntu Server · Kali Linux

## 🔥 Firewall propio en Python

<!-- Tu diferenciador. Describe el motor y los dos módulos. -->
Motor de decisión que intercepta el tráfico vía **NFQUEUE** y bloquea según reglas (`reglas.json`). Incluye dos módulos propios:
- **Evaluación de detecciones** — _(pendiente de ampliar)_
- **Reconstrucción de incidentes** — _(pendiente de ampliar)_

➡️ Detalle y código en [`firewall/`](firewall/).

## 🚨 Detección en Wazuh

Reglas propias para cazar las técnicas del escenario (escaneos, inyecciones web, accesos a datos, actividad del honeypot). _(Listado de reglas y qué detecta cada una → [`wazuh/`](wazuh/).)_

## 🍯 Honeypot en AWS

Honeypot Cowrie (SSH) + web señuelo, **expuesto a internet durante 2 semanas**. Se publican únicamente **estadísticas agregadas** del tráfico recibido. _(Detalle → [`docs/honeypot-aws.md`](docs/honeypot-aws.md).)_

## ⚔️ Pentest purple team

Auditoría de caja gris del portal, con cada técnica mapeada a **MITRE ATT&CK**, **OWASP Top 10** y **CVSS**, y cruzada con la detección de la defensa.

| # | Técnica | OWASP | Severidad | ¿Detectado? |
|---|---|---|---|---|
| F-02 | Inyección SQL (login) | A03 | 🔴 Crítico | ⚠️ Parcial |
| F-04 | Inyección de comandos | A03 | 🟠 Alto | ✅ |
| F-05 | Path traversal / LFI | A01 | 🟠 Alto | ✅ |
| F-06 | XSS reflejado | A03 | 🟡 Medio | ✅ |
| F-09 | Exposición de datos sensibles | A01 | 🟠 Alto | ❌ |

➡️ Informes completos en [`informes/`](informes/).

## 📊 Resultados y matriz de detección

<!-- Resumen de qué vio y qué NO vio la defensa (huecos). -->
_(Pendiente: resumen de la matriz purple completa + capturas del dashboard.)_

## 📑 Documentación e informes

- 📄 **Informe técnico** — hallazgos con CVSS, OWASP y evidencias.
- 📄 **Informe ejecutivo** — resumen para dirección.

## 🧠 Lecciones aprendidas / mejoras futuras

_(Pendiente: 3-5 aprendizajes + próximos pasos.)_

## ⚠️ Alcance y uso autorizado

Todo el entorno es un **laboratorio aislado y de mi propiedad**, montado con fines educativos. Ebro Games, sus empleados y sus datos son **ficticios**. Las técnicas ofensivas se ejecutaron únicamente sobre máquinas propias y dentro del alcance acordado.

---

_Autor: **Michael Carcellé** (TraceSpecterX) · Proyecto personal de ciberseguridad._
