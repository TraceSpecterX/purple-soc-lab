# 🎯 Portal web de Ebro Games (el objetivo)

El portal corporativo ficticio de Ebro Games. Es la aplicación **deliberadamente vulnerable** del laboratorio: el objetivo contra el que se lanzan los ataques y sobre el que después se miden las detecciones de Wazuh. La idea es la de un DVWA, pero con una web realista y un escenario propio: un estudio de videojuegos con material confidencial y datos de empleados que alguien querría robar.

Corre sobre **Apache + PHP + MySQL** en `ubuntu-victima` (10.50.0.20).

> ⚠️ Contiene vulnerabilidades **por diseño**. No está pensado para desplegarse fuera de un entorno aislado. La empresa, los juegos, los empleados y los datos son inventados.

![Home del portal](img/portal-home.png)

## Qué protege (y qué se busca robar)

La intranet guarda tres activos sensibles, que son el objetivo final del atacante:

- **`rrhh/empleados.csv`** — los datos de los 20 empleados.
- **`confidencial/codigo-fuente.txt`** — referencia al repositorio de código.
- **`confidencial/delta-vendetta-gdd.txt`** — el diseño de un juego **no anunciado**.

El acceso está detrás de un login… que se puede saltar. Y una vez dentro, hay más de un camino hasta el servidor.

![Login de la intranet](img/portal-login.png)

## Las vulnerabilidades (por diseño)

Cada fallo es intencionado y está marcado en el código. Son los que luego disparan las reglas propias de Wazuh (`100130-100135`).

| Vector | Fichero | Clase |
|---|---|---|
| **LFI** | `index.php` (`?page=`) | OWASP A03 |
| **SQL Injection** (bypass de login) | `pages/intranet.php` | OWASP A03 |
| **Command Injection** → reverse shell | `pages/estado.php` | OWASP A03 · T1059 |
| **Path Traversal** | `descargar.php` (`?file=`) | OWASP A01 |
| **XSS reflejado** | `pages/noticias.php` (`?q=`) | OWASP A03 · T1059.007 |

### 1 · SQL Injection — `pages/intranet.php`

El login concatena usuario y contraseña directamente en la consulta, sin consultas preparadas:

```php
$u = $_POST['usuario'] ?? '';
$p = $_POST['password'] ?? '';
// SQLi por diseño:
$sql = "SELECT usuario, departamento FROM cuentas WHERE usuario = '$u' AND password = '$p'";
```

Un `usuario` como `' OR '1'='1' -- ` entra sin saber ninguna contraseña: la consulta devuelve la primera fila de la tabla, así que la sesión se abre como la cuenta `direccion`. Además, el saludo («Hola, _usuario_») refleja lo consultado, lo que permite encadenar un **UNION** para volcar la tabla de cuentas.

![Bypass del login: la sesión se abre como la primera cuenta, «direccion»](img/portal-sqli.png)

### 2 · Command Injection — `pages/estado.php`

Una "herramienta IT" de ping pasa la entrada del formulario tal cual a la shell:

```php
$host = $_POST['host'] ?? '';
// VULNERABLE POR DISEÑO: la entrada se pasa SIN SANEAR a la shell
$salida = shell_exec("ping -c 2 " . $host . " 2>&1");
```

Un `host` como `10.50.0.10; id` ejecuta comandos arbitrarios. Es el punto por el que entra la reverse shell del pentest.

![Command injection en la herramienta de estado](img/portal-cmdi.png)

### 3 · Path Traversal — `descargar.php`

La descarga del kit de prensa concatena el nombre del fichero sin validarlo:

```php
$base = __DIR__ . '/prensa/';
$file = $_GET['file'] ?? '';
// VULNERABLE POR DISEÑO: $file no se sanea -> Path Traversal
$ruta = $base . $file;
```

Un `?file=../../../../etc/passwd` sirve cualquier archivo que el servidor pueda leer.

![Path traversal: descargar.php sirviendo /etc/passwd](img/portal-traversal.png)

### 4 · LFI — `index.php`

El router incluye la página pedida por parámetro, sin lista blanca estricta:

```php
$page = $_GET['page'] ?? 'inicio.php';
...
include "pages/" . $page;
```

Un `?page=../../../../etc/passwd` incluye y muestra cualquier fichero del sistema.

![LFI: index.php incluyendo /etc/passwd](img/portal-lfi.png)

### 5 · XSS reflejado — `pages/noticias.php`

El término de búsqueda se imprime sin escapar:

```php
<?php if (isset($_GET['q']) && $_GET['q'] !== ''): ?>
  <p class="resultados">Resultados para: <?= $_GET['q'] ?></p>
<?php endif; ?>
```

Un `?q=<script>alert('XSS-Ebro')</script>` se ejecuta en el navegador.

![XSS reflejado ejecutándose](img/portal-xss.png)

## Un antipatrón extra: contraseñas en texto plano

La tabla `cuentas` (en [`db/schema.sql`](db/schema.sql)) guarda las contraseñas de los 6 departamentos **en texto plano**, a propósito, como hallazgo adicional. En un entorno real irían con `password_hash()`. La credencial del usuario de base de datos va **redactada** en `includes/db.php`.

## Estructura

```
portal/
├── index.php            → router (LFI)
├── descargar.php        → descarga de prensa (path traversal)
├── includes/            → header, footer, conexión a BD (credencial redactada)
├── pages/               → inicio, juegos, noticias (XSS), intranet (SQLi),
│                          estado (command injection), directorio…
├── db/schema.sql        → esquema + datos de la intranet (6 cuentas, 20 empleados)
├── confidencial/        → material confidencial (objetivo de exfiltración)
├── rrhh/empleados.csv   → listado de empleados (objetivo de exfiltración)
├── assets/              → css, js, fuentes .woff2 autoalojadas
└── img/                 → capturas del portal en marcha
```
