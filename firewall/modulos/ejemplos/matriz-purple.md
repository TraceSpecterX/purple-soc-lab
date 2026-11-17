# Matriz de detección (purple) — atacante `10.50.0.31`

Generada automáticamente a partir de las alertas de Wazuh y el registro del firewall.

| Técnica | MITRE | OWASP | Wazuh | Firewall | Detección |
|---|---|---|---|---|---|
| XSS reflejado | T1059.007 | A03 | 100135 · nivel 13 · 1 alertas | registró | ✅ Detectado |
| Inyección de comandos | T1059 | A03 | 100132 · nivel 12 · 1 alertas | registró | ✅ Detectado |
| Escaneo de directorios | T1595/T1083 | — | 100134 · nivel 10 · 1 alertas | registró | ✅ Detectado |
| Escaneo (múltiples 4xx) | T1595 | — | 31151 · nivel 10 · 1 alertas | registró | ✅ Detectado |
| Path traversal / LFI | T1083 | A01 | 100130 · nivel 10 · 1 alertas | registró | ✅ Detectado |
| Enumeración local | T1082 | — | 100120 / 100121 · nivel 10 · 2 alertas | — | ✅ Detectado |
| Escaneo (errores 400) | T1595 | — | 31101 · nivel 5 · 1 alertas | registró | ✅ Detectado |
| Inyección SQL | T1190 | A03 | 31122 · nivel 5 · 1 alertas | registró | ✅ Detectado |
| Egress bloqueado (puerto 4444) | T1059 | — | — (sin alerta) | bloqueó | ⚠️ Solo firewall |
