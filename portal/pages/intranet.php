<?php
require_once __DIR__ . '/../includes/db.php';
if (isset($_GET['logout'])) { $_SESSION = []; session_destroy(); }

$error = '';
if ($_SERVER['REQUEST_METHOD'] === 'POST' && empty($_SESSION['usuario'])) {
    $u = $_POST['usuario'] ?? '';
    $p = $_POST['password'] ?? '';
    // SQLi por diseño:
    $sql = "SELECT usuario, departamento FROM cuentas WHERE usuario = '$u' AND password = '$p'";
    $res = $mysqli->query($sql);
    if ($res && $res->num_rows > 0) {
        $row = $res->fetch_assoc();
        $_SESSION['usuario'] = $row['usuario'];
        $_SESSION['departamento'] = $row['departamento'];
    } else { $error = 'Usuario o contraseña incorrectos.'; }
}
$logueado = !empty($_SESSION['usuario']);
?>
<?php if ($logueado): ?>
<section class="intranet">
  <div class="eyebrow">INTRANET · ACCESO RESTRINGIDO</div>
  <h1>Hola, <?= htmlspecialchars($_SESSION['usuario']) ?></h1>
  <p class="lead">Departamento: <?= htmlspecialchars($_SESSION['departamento']) ?> ·
     <a href="index.php?page=intranet.php&amp;logout=1">Cerrar sesión</a></p>

  <h2>Directorio</h2>
  <ul class="confid-list">
    <li><a href="index.php?page=directorio.php">Directorio de empleados</a> — listado completo del personal</li>
  </ul>

  <h2>Herramientas IT</h2>
  <ul class="confid-list">
    <li><a href="index.php?page=estado.php">Estado del servidor (ping)</a> — diagnóstico de red</li>
  </ul>

  <h2>Material confidencial</h2>
  <h3>Teaser de prueba · Delta Vendetta</h3>
  <p class="lead">Vídeo promocional en preparación. No distribuir.</p>
  <video class="teaser-video" controls preload="metadata" poster="/assets/img/delta-vendetta.png">
    <source src="/assets/video/teaser-delta-vendetta.mp4" type="video/mp4">
    Tu navegador no puede reproducir este vídeo.
  </video>
  <ul class="confid-list">
    <li><a href="/rrhh/empleados.csv">Listado de RR. HH. (CSV)</a> — datos de los 20 empleados</li>
    <li><a href="/confidencial/codigo-fuente.txt">Repositorio de código fuente</a></li>
    <li><a href="/confidencial/delta-vendetta-gdd.txt">Delta Vendetta — diseño (en desarrollo)</a></li>
  </ul>
</section>
<?php else: ?>
<section class="login">
  <div class="eyebrow">ACCESO EMPLEADOS</div>
  <h1>Intranet Ebro Games</h1>
  <?php if ($error): ?><p class="login-error"><?= htmlspecialchars($error) ?></p><?php endif; ?>
  <form method="post" action="index.php?page=intranet.php" class="login-form">
    <label>Usuario <input type="text" name="usuario" autocomplete="off"></label>
    <label>Contraseña <input type="password" name="password" autocomplete="off"></label>
    <button type="submit" class="btn">Entrar</button>
  </form>
</section>
<?php endif; ?>
