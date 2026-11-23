# 📑 Informes

Los dos entregables del pentest, cada uno pensado para un público distinto. Es la misma auditoría contada en dos registros: uno técnico y uno de negocio.

## 📄 Informe técnico

[`Informe_Tecnico_Ebro_Games.pdf`](Informe_Tecnico_Ebro_Games.pdf)

El informe completo para un equipo de seguridad. Incluye:
- **Alcance y metodología** del pentest.
- **Hallazgos** uno a uno (SQLi, command injection, LFI/path traversal, XSS, exposición de datos sensibles), cada uno con su **CVSS 3.1**, su categoría **OWASP Top 10** y la evidencia.
- **Explotación y post-explotación**: reverse shell, enumeración, persistencia y exfiltración.
- **Matriz purple team** (ataque ↔ detección) con los huecos de visibilidad.
- **Recomendaciones** de remediación priorizadas.

## 📄 Informe ejecutivo

[`Informe_Ejecutivo_Ebro_Games.pdf`](Informe_Ejecutivo_Ebro_Games.pdf)

La versión corta para dirección, **sin tecnicismos**. Traduce los hallazgos a riesgo de negocio (protección del código, del lanzamiento no anunciado y de los datos de empleados / RGPD), con un **scorecard** de estado y una llamada a la acción clara: qué aprobar y por qué.

---

> Ambos informes usan datos **ficticios** de Ebro Games y las contraseñas aparecen **enmascaradas**. Son material de portfolio, no una auditoría de una empresa real.
