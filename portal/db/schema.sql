-- =============================================================
--  Ebro Games · Esquema de la base de datos del portal
-- =============================================================
--  Base de datos de la intranet corporativa (ficticia).
--
--  AVISO: este laboratorio usa A PROPOSITO malas practicas para
--  poder practicar ataques y, sobre todo, su DETECCION:
--    - Contrasenas de cuentas en TEXTO PLANO (antipatron / hallazgo).
--    - Usuario de BD con credencial debil (redactada mas abajo).
--  En un entorno real se usaria hashing (password_hash) y secretos
--  fuera del codigo.
-- =============================================================

CREATE DATABASE IF NOT EXISTS ebrogames CHARACTER SET utf8mb4;
USE ebrogames;

-- --- Cuentas de acceso a la intranet (6 departamentos) -------
-- NOTA: contrasenas en texto plano DE FORMA INTENCIONADA (hallazgo).
DROP TABLE IF EXISTS cuentas;
CREATE TABLE cuentas (
  id INT AUTO_INCREMENT PRIMARY KEY,
  usuario VARCHAR(50) NOT NULL,
  password VARCHAR(100) NOT NULL,
  departamento VARCHAR(60) NOT NULL
);
INSERT INTO cuentas (usuario, password, departamento) VALUES
('direccion','D1reccion2026','Dirección y Producción'),
('programacion','Pr0gram2026','Programación'),
('arte','Art3Ebro2026','Arte y Diseño'),
('qa','QaTest2026','QA — Pruebas de calidad'),
('it','ItS3g2026','IT y Seguridad'),
('rrhh','RRHH2026delta','Administración y RR. HH.');

-- --- Directorio de empleados (20) ----------------------------
DROP TABLE IF EXISTS empleados;
CREATE TABLE empleados (
  id INT AUTO_INCREMENT PRIMARY KEY,
  nombre VARCHAR(80), departamento VARCHAR(60),
  email VARCHAR(120), puesto VARCHAR(80), activos VARCHAR(160)
);
INSERT INTO empleados (nombre, departamento, email, puesto, activos) VALUES
('Miguel Casanova','Dirección y Producción','miguel.casanova@ebrogames.com','Fundador y director general','Presupuestos, planificación y fechas de lanzamiento.'),
('Lydia Estévez','Dirección y Producción','lydia.estevez@ebrogames.com','Productora ejecutiva','Presupuestos, planificación y fechas de lanzamiento.'),
('Nicolas Kourte','Programación','nicolas.kourte@ebrogames.com','Responsable de desarrollo','Código fuente, herramientas y versiones del juego.'),
('Daniela Buenafuente','Programación','daniela.buenafuente@ebrogames.com','Programadora de gameplay','Código fuente, herramientas y versiones del juego.'),
('Gabriel Ferrán','Programación','gabriel.ferran@ebrogames.com','Programador de backend','Código fuente, herramientas y versiones del juego.'),
('Maria Arcos','Programación','maria.arcos@ebrogames.com','Programadora de herramientas internas','Código fuente, herramientas y versiones del juego.'),
('Javier Candela','Programación','javier.candela@ebrogames.com','Programador del motor gráfico','Código fuente, herramientas y versiones del juego.'),
('Violeta Olivares','Programación','violeta.olivares@ebrogames.com','Programadora de interfaces','Código fuente, herramientas y versiones del juego.'),
('Alicia Fontaneda','Arte y Diseño','alicia.fontaneda@ebrogames.com','Director de arte','Personajes, escenarios, animaciones y diseños.'),
('Roberto Sainz','Arte y Diseño','roberto.sainz@ebrogames.com','Artista 3D','Personajes, escenarios, animaciones y diseños.'),
('Sergio Aguedo','Arte y Diseño','sergio.aguedo@ebrogames.com','Animador','Personajes, escenarios, animaciones y diseños.'),
('Cecilia Aurelio','Arte y Diseño','cecilia.aurelio@ebrogames.com','Diseñadora de niveles','Personajes, escenarios, animaciones y diseños.'),
('Julia Canelo','QA — Pruebas de calidad','julia.canelo@ebrogames.com','Responsable de QA','Vídeos de pruebas, informes de errores y versiones internas.'),
('Tyson Williams','QA — Pruebas de calidad','tyson.williams@ebrogames.com','Tester','Vídeos de pruebas, informes de errores y versiones internas.'),
('Ariadna Carrà','QA — Pruebas de calidad','ariadna.carra@ebrogames.com','Tester','Vídeos de pruebas, informes de errores y versiones internas.'),
('Ferran Cucurella','IT y Seguridad','ferran.cucurella@ebrogames.com','Administrador de sistemas','Servidores, cuentas, permisos, registros y alertas.'),
('Jana Quintana','IT y Seguridad','jana.quintana@ebrogames.com','Técnica de soporte','Servidores, cuentas, permisos, registros y alertas.'),
('Aura Salamanca','IT y Seguridad','aura.salamanca@ebrogames.com','Analista SOC','Servidores, cuentas, permisos, registros y alertas.'),
('Mia Rosales','Administración y RR. HH.','mia.rosales@ebrogames.com','Administrativa de finanzas','Contratos, facturas y expedientes.'),
('Fran González','Administración y RR. HH.','fran.gonzalez@ebrogames.com','Responsable de Recursos Humanos','Contratos, facturas y expedientes.');

-- --- Usuario de la aplicacion --------------------------------
-- La contrasena real va REDACTADA; pon la tuya al reproducir el lab.
CREATE USER IF NOT EXISTS 'ebro_web'@'localhost' IDENTIFIED BY '********';
GRANT SELECT ON ebrogames.* TO 'ebro_web'@'localhost';
FLUSH PRIVILEGES;
