<!DOCTYPE html>
<html lang="es">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Ebro Games · <?= htmlspecialchars($titulo ?? 'Inicio') ?></title>
  <link rel="icon" href="/assets/img/favicon.svg?v=2">
  <link rel="stylesheet" href="/assets/css/style.css?v=3">
  <link rel="stylesheet" href="/assets/css/rediseno.css?v=12">
</head>
<body class="<?= htmlspecialchars($bodyclass ?? '') ?>">
  <header class="site-header">
    <a class="logo" href="index.php?page=inicio.php">EBRO <span>GAMES</span></a>
    <nav class="site-nav">
      <a href="index.php?page=inicio.php"   class="<?= ($activo ?? '')==='inicio.php'  ?'active':'' ?>">Inicio</a>
      <a href="index.php?page=juegos.php"   class="<?= ($activo ?? '')==='juegos.php'  ?'active':'' ?>">Juegos</a>
      <a href="index.php?page=noticias.php" class="<?= ($activo ?? '')==='noticias.php'?'active':'' ?>">Noticias</a>
      <a href="index.php?page=prensa.php"   class="<?= ($activo ?? '')==='prensa.php'  ?'active':'' ?>">Prensa</a>
      <a href="index.php?page=intranet.php" class="<?= ($activo ?? '')==='intranet.php'?'active':'' ?>">Intranet</a>
    </nav>
  </header>
  <main class="site-main">
