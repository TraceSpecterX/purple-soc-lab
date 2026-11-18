<?php
// NOTA DE SEGURIDAD: en el laboratorio este archivo contenia una credencial
// debil hardcodeada (antipatron INTENCIONADO, documentado como hallazgo).
// Aqui va redactada; define la contrasena real en tu entorno.
$mysqli = new mysqli('localhost', 'ebro_web', '********', 'ebrogames');
if ($mysqli->connect_errno) { die('Error de conexión con la base de datos.'); }
$mysqli->set_charset('utf8mb4');
