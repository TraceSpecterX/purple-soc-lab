# 📑 Informe de auditoría

[`Informe_Pentest_Ebro_Games.pdf`](Informe_Pentest_Ebro_Games.pdf)

Un único documento que cuenta la auditoría de caja gris del portal de Ebro Games en dos niveles de lectura: uno para dirección y otro para el equipo técnico.

| Apartado | Contenido |
|---|---|
| **1. Introducción** | Objetivo del proyecto y resultado de la prueba. |
| **2. Informe ejecutivo** | Alcance y reglas de enganche, resumen de riesgo por criticidad, impacto de negocio, ataques más probables y plan de acción priorizado. |
| **3. Informe técnico** | Metodología y herramientas, entorno y **hallazgos H-01 a H-09**, cada uno con **CVSS 3.1**, **OWASP Top 10:2025**, **MITRE ATT&CK** y remediación. |
| **4. Conclusión general** | Qué se consiguió, qué resistió y qué hay que corregir primero. |
| **5. Anexos** | Cadena de ataque paso a paso con las capturas como evidencia y referencias. |

**Resumen:** 8 hallazgos explotables (1 crítico, 4 altos, 2 medios, 1 bajo) y 1 punto fuerte (no se consiguió `root`). La medición purple team muestra qué detectó la defensa (Wazuh y el firewall propio) y dónde quedan huecos de visibilidad.

---

> Proyecto personal de portfolio. Ebro Games, sus empleados y sus datos son **ficticios**, y las contraseñas y sesiones aparecen **ofuscadas** en las capturas. No es una auditoría de una empresa real.
