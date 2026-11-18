<?php
// Descarga de ficheros del kit de prensa.
$base = __DIR__ . '/prensa/';
$file = $_GET['file'] ?? '';
// VULNERABLE POR DISENO: $file no se sanea -> Path Traversal
$ruta = $base . $file;

if ($file === '' || !is_file($ruta)) {
    http_response_code(404);
    echo "Fichero no encontrado.";
    exit;
}
header('Content-Type: application/octet-stream');
header('Content-Disposition: attachment; filename="' . basename($file) . '"');
header('Content-Length: ' . filesize($ruta));
readfile($ruta);
