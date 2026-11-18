<?php
require_once __DIR__ . '/../includes/db.php';
if (empty($_SESSION['usuario'])) {
  echo '<section class="intranet"><div class="eyebrow">ACCESO RESTRINGIDO</div>';
  echo '<h1>No disponible</h1><p class="lead">Debes '
     . '<a href="index.php?page=intranet.php">iniciar sesion</a>.</p></section>';
  return;
}
?>
<section class="intranet">
  <div class="eyebrow">INTRANET &middot; DIRECTORIO</div>
  <h1>Directorio de empleados</h1>
  <p class="lead"><a href="index.php?page=intranet.php">&larr; Volver a la intranet</a></p>
  <table class="dir">
    <thead><tr><th>Nombre</th><th>Departamento</th><th>Correo</th><th>Puesto</th><th>Activos</th></tr></thead>
    <tbody>
    <?php $emp = $mysqli->query("SELECT nombre, departamento, email, puesto, activos FROM empleados ORDER BY id");
    while ($e = $emp->fetch_assoc()): ?>
      <tr><td><?= htmlspecialchars($e['nombre']) ?></td>
          <td><?= htmlspecialchars($e['departamento']) ?></td>
          <td><?= htmlspecialchars($e['email']) ?></td>
          <td><?= htmlspecialchars($e['puesto']) ?></td>
          <td><?= htmlspecialchars($e['activos']) ?></td></tr>
    <?php endwhile; ?>
    </tbody>
  </table>
</section>
