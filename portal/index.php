<?php
session_start();

$page = $_GET['page'] ?? 'inicio.php';

if (isset($_GET['logout'])) { $_SESSION = []; }

$titulos = [
  'inicio.php'=>'Inicio','juegos.php'=>'Juegos','noticias.php'=>'Noticias','intranet.php'=>'Intranet',
  'prensa.php'=>'Prensa','directorio.php'=>'Directorio','estado.php'=>'Estado del servidor','sobre.php'=>'Sobre nosotros',
  'juego-mosquito.php'=>'Mosquito Attack','juego-odyssey.php'=>'Ebro Odyssey',
  'juego-fangar.php'=>'Fangar Horizon','juego-delta.php'=>'Delta Vendetta',
];
$titulo = $titulos[$page] ?? 'Ebro Games';

$paginas_intranet = ['intranet.php','directorio.php','estado.php'];

if (strpos($page, 'juego') === 0)                 { $activo = 'juegos.php'; }
elseif (in_array($page, $paginas_intranet, true)) { $activo = 'intranet.php'; }
else                                              { $activo = $page; }

$fondos = [
  'inicio.php'=>'pg-inicio','juegos.php'=>'pg-juegos','noticias.php'=>'pg-noticias',
  'intranet.php'=>'pg-intranet','prensa.php'=>'pg-intranet-in',
  'juego-mosquito.php'=>'pg-mosquito','juego-odyssey.php'=>'pg-odyssey','juego-fangar.php'=>'pg-fangar','juego-delta.php'=>'pg-delta','sobre.php'=>'pg-sobre',
];
$bodyclass = $fondos[$page] ?? '';
if (in_array($page, $paginas_intranet, true) && !empty($_SESSION['usuario'])) {
    $bodyclass = 'pg-intranet-in';
}

// intranet.php procesa el login dentro de la página, después de calcular la clase del <body>.
// Si al final hay sesión, se corrige aquí la clase para que el fondo sea el de la intranet logueada.
ob_start();
include "includes/header.php";
include "pages/" . $page;
include "includes/footer.php";
$html = ob_get_clean();
if ($bodyclass === 'pg-intranet' && !empty($_SESSION['usuario'])) {
    $html = str_replace('<body class="pg-intranet"', '<body class="pg-intranet-in"', $html);
}
echo $html;
