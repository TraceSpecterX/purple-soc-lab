<?php // VULNERABLE (fase 9): XSS reflejado intencionado. El término de búsqueda se imprime sin htmlspecialchars(). ?>
<form method="get" action="index.php" class="buscador">
  <input type="hidden" name="page" value="noticias.php">
  <input type="text" name="q" placeholder="Buscar noticias">
  <button type="submit">Buscar</button>
</form>
<?php if (isset($_GET['q']) && $_GET['q'] !== ''): ?>
  <p class="resultados">Resultados para: <?= $_GET['q'] ?></p>
<?php endif; ?>

<h2>Noticias</h2>
<ul class="news">
  <li><time>21/10/2026</time><p><strong>Delta Vendetta</strong> ya tiene título oficial. El juego está en desarrollo y su fecha de lanzamiento se anunciará más adelante.</p><img class="news-cover" src="/assets/img/delta-vendetta-logo.webp" alt="Logotipo de Delta Vendetta" loading="lazy"></li>
  <li><time>10/10/2026</time><p>Ampliamos el estudio en El Delta del Ebro: nuevas incorporaciones al equipo.</p></li>
  <li><time>12/09/2026</time><p>Teaser misterioso: "algo grande se cuece en el Delta". El equipo no da detalles.</p></li>
  <li><time>08/07/2026</time><p><strong>Fangar Horizon</strong> estrena modo foto en su parche 1.1.</p></li>
  <li><time>30/05/2026</time><p><strong>Fangar Horizon</strong>: lanzamiento mundial en Steam, Epic, Microsoft Store y Mac App Store.</p></li>
  <li><time>15/04/2026</time><p>Parche 1.2 de <strong>Ebro Odyssey</strong>: correcciones y un nivel secreto en el Delta.</p></li>
  <li><time>28/02/2026</time><p><strong>Ebro Odyssey</strong> ya disponible en todas las tiendas.</p></li>
  <li><time>05/12/2025</time><p>Beta cerrada de <strong>Fangar Horizon</strong> para la comunidad.</p></li>
  <li><time>18/09/2025</time><p>Arranca el desarrollo de <strong>Ebro Odyssey</strong>.</p></li>
  <li><time>02/06/2025</time><p>Parche 1.2 de <strong>Mosquito Attack</strong>: nuevas oleadas y el jefe "Mosquit Rei".</p></li>
  <li><time>20/03/2025</time><p>&iexcl;<strong>Mosquito Attack</strong> ya disponible en Steam, Epic, Microsoft Store y Mac App Store!</p></li>
  <li><time>15/01/2025</time><p>Anunciamos <strong>Mosquito Attack</strong>, el primer juego del estudio.</p></li>
</ul>
