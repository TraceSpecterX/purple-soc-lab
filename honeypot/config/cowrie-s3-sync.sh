#!/bin/bash
# Sube los logs del honeypot a S3 (prefijo honeypot/) cada 5 minutos (cowrie-s3-sync.timer).
# Se ejecuta como root: lee los logs de Cowrie y de nginx sin cambiar sus permisos.
set -euo pipefail
DESTINO=s3://<BUCKET>/honeypot
TMP=$(mktemp -d)
trap 'rm -rf "$TMP"' EXIT

subir() {   # subir <archivo de origen> <nombre en S3>
  cp "$1" "$TMP/$2"
  /usr/local/bin/aws s3 cp "$TMP/$2" "$DESTINO/$2" --only-show-errors
}

subir /home/cowrie/cowrie/var/log/cowrie/cowrie.log  cowrie.log
subir /home/cowrie/cowrie/var/log/cowrie/cowrie.json cowrie.json
if [ -f /var/log/nginx/ebro-access.log ]; then
  subir /var/log/nginx/ebro-access.log ebro-access.log
fi
