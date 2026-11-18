<?php
// Herramienta IT: estado del servidor (ping). Requiere sesion iniciada.
if (empty($_SESSION['usuario'])) {
  echo '<section class="intranet"><div class="eyebrow">ACCESO RESTRINGIDO</div>';
  echo '<h1>Herramienta no disponible</h1><p class="lead">Debes '
     . '<a href="index.php?page=intranet.php">iniciar sesion</a> para usarla.</p></section>';
  return;
}

$salida = '';
$host = '';
if ($_SERVER['REQUEST_METHOD'] === 'POST') {
  $host = $_POST['host'] ?? '';
  // VULNERABLE POR DISENO: la entrada se pasa SIN SANEAR a la shell (Command Injection)
  $salida = shell_exec("ping -c 2 " . $host . " 2>&1");
}
?>
<section class="intranet">
  <div class="eyebrow">HERRAMIENTAS IT &middot; ESTADO DEL SERVIDOR</div>
  <h1>Estado del servidor</h1>
  <p class="lead"><a href="index.php?page=intranet.php">&larr; Volver a la intranet</a></p>
  <p class="lead">Comprueba la conectividad haciendo ping a un host o IP.</p>

  <form method="post" action="index.php?page=estado.php" class="login-form" style="max-width:420px;">
    <label>Host o IP
      <input type="text" name="host" value="<?= htmlspecialchars($host) ?>" placeholder="10.50.0.10" autocomplete="off">
    </label>
    <button type="submit" class="btn">Comprobar</button>
  </form>

  <?php if ($salida !== '' && $salida !== null): ?>
    <pre class="cmd-output"><?= htmlspecialchars($salida) ?></pre>
  <?php endif; ?>
</section>
