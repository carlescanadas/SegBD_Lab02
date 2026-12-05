# Actividad 2: hardening de PostgreSQL y MySQL

Laboratorio local con datos sintéticos para comparar SQL vulnerable y parametrizado, autenticación, privilegios mínimos, aislamiento de red, TLS en PostgreSQL, registros operativos, cifrado de un campo con `pgcrypto` y restauración de ambos motores.

## Estado de esta revisión

Se corrige el error de arranque `unable to find group 0 # herramienta...` y un segundo defecto en el formato de las sentencias de creación de usuarios MySQL. La revisión local supera **25 pruebas unitarias, de regresión y de configuración**; incluye una PKI temporal real y pruebas de orquestación con Docker simulado. **No se ha ejecutado la integración PostgreSQL/MySQL de esta revisión en el entorno de revisión.** Los resultados de integración se generan exclusivamente al ejecutar el laboratorio con Docker real; los tests sin Docker no se incorporan a `evidence/` como resultados de bases de datos.

El diagnóstico y su alcance constan en `docs/INCIDENCIA_ARRANQUE.md` y `docs/VALIDACION_REVISION.md`.

## Requisitos

Docker Desktop abierto y con el motor disponible, Docker Compose v2, `make`, Python 3.9 o posterior en el host y OpenSSL. El contenedor de herramientas usa Python 3.11. No es necesario instalar conectores SQL en el Mac. La primera construcción necesita Internet para imágenes y dependencias. Se recomienda asignar 4–6 GiB de memoria a Docker.

Las imágenes mantienen sus variantes nativas; no se fuerza emulación `amd64`. El registro aportado acredita descarga y construcción en el Mac ARM64 antes del fallo de identidad del contenedor. Esa observación no equivale a haber validado de extremo a extremo esta revisión.

## Actualizar la instalación que falló

Conserva la carpeta actual del laboratorio y su estado privado. Extrae el ZIP corregido en **otra carpeta** y copia su contenido de fuentes sobre la instalación actual. Por ejemplo, si la copia extraída está en `~/Downloads/SegBD_Lab02_revision/SegBD_Lab02`:

```bash
cd ~/Downloads/SegBD_Lab02
make down
rsync -av ~/Downloads/SegBD_Lab02_revision/SegBD_Lab02/ ./
make doctor
make unit
make
```

La copia no usa `--delete`: los archivos nuevos se actualizan sin eliminar `.runtime/`, `.secrets/`, `certs/`, `evidence/`, `backups/` o `.env`. El ZIP de fuentes no contiene esos datos. Si eliges otra ruta para extraerlo, sustituye solo la ruta de origen de `rsync`. No reemplaces toda la carpeta con una operación que elimine su contenido anterior.

**No borres `.secrets/` ni `.runtime/` conservando los volúmenes.** Las contraseñas y el ID de proyecto deben seguir asociados al estado existente. `make setup` detecta secretos ausentes en una instalación ya identificada y se detiene antes de generar contraseñas nuevas.

## Primera ejecución o repetición completa

```bash
make doctor
make
make down
```

`make` prepara credenciales y certificados locales, ejecuta las pruebas sin Docker, arranca el escenario vulnerable, ejecuta sus ensayos, lo detiene, arranca el protegido, repite los ensayos y verifica las copias/restauraciones. El escenario protegido queda activo al finalizar. `make down` detiene exclusivamente los proyectos de esta instalación y preserva los volúmenes.

El primer arranque crea un ID aleatorio en `.runtime/instance-id`. Cada instalación usa los proyectos `sqlab-<id>-vulnerable` y `sqlab-<id>-secure` con volúmenes separados. Los scripts de inicialización crean las tablas que falten y los tres usuarios sintéticos sin borrar registros existentes; los datos no se trasladan entre los dos escenarios. La restauración reemplaza solamente la base de ensayo `tienda_restore` del proyecto protegido, nunca `tienda`.

Los puertos vulnerables se publican en `127.0.0.1:15432` y `127.0.0.1:13306`. Si están ocupados, copia `.env.example` a `.env` y cambia `LAB_PG_PORT`/`LAB_MYSQL_PORT`. Compose resuelve estos valores; el script no ejecuta `.env` como código. El escenario protegido no publica puertos SQL y usa una red Docker interna.

## Ejecución por fases

```bash
make setup
make vulnerable
make test-vulnerable
make secure
make test-secure
make backup
make report
make check-repo
make package
```

`make vulnerable` y `make secure` reconstruyen la imagen de herramientas cuando cambia el Dockerfile; no hace falta borrar imágenes o volúmenes. Los registros de una ejecución anterior se archivan bajo `evidence/history/` antes de iniciar una nueva. Repetir una prueba de inyección no acumula las filas sintéticas del propio caso.

## Qué comprueba cada evidencia

| Archivo dentro de `evidence/<escenario>/` | Contenido y límite |
|---|---|
| `metadata.json` | ID de ejecución, fecha UTC, versiones del host, arquitectura, commit si existe Git, estado de cambios y SHA-256 de las fuentes. Una copia ZIP tiene `git_commit: null`; no se inventa un commit. |
| `summary.json` | 8 casos vulnerables o 13 protegidos, con entrada, resultado observado, estado, marcas de tiempo y duración por caso. Un fallo de conexión no se acepta automáticamente como una defensa. |
| `host_checks.json` | 2 comprobaciones de puertos/red en vulnerable; 5 en protegido: dos de red y tres de presencia del marcador en logs PG, MySQL general y MySQL slow. |
| `test-console.log`, `bootstrap.log`, `build.log` | Salida redactada de cada etapa que se haya alcanzado. |
| `postgres.log`, `mysql-general.log`, `mysql-slow.log`, `services.log` | Extractos operativos redactados de los servicios. La búsqueda de un marcador propio vincula la auditoría con el ensayo. |
| `failure.json` | Etapa y código de salida cuando una operación falla; conserva diagnóstico incluso si no se generó `summary.json`. |
| `files.sha256` | Huella de los archivos de esa ejecución. Permite detectar cambios frente al manifiesto; no acredita por sí sola autenticidad o autoría. |
| `recovery.json` (protegido) | Recuentos y hashes de las cuatro tablas originales/restauradas; distingue PASS y FAIL. |
| `backup-manifest.json`, `recovery-operation.json` (protegido) | Tamaño y SHA-256 de los dumps, fechas y duración de la operación. No se identifica esa duración con un RTO garantizado. |

Nota. Elaboración propia a partir de los scripts de esta revisión y del enunciado de la actividad 2.

Para resumir resultados reales y comprobar que las evidencias no se han mezclado:

```bash
make report
```

Solo una ejecución completa y sin fallos permite obtener 8/8 casos vulnerables, 13/13 protegidos, 2/2 controles de host vulnerables, 5/5 protegidos y cuatro comparaciones de restauración correctas. Estos números describen **el criterio de aceptación**, no resultados precargados.

## Alcance de las defensas

Las consultas parametrizadas mantienen los datos separados de SQL. La prioridad se valida como entero del 1 al 5; un apóstrofo legítimo se conserva como texto. `app_lab` dispone de DML sobre `usuarios` y `notas`; no se usa el administrador para las pruebas de aplicación del escenario protegido.

PostgreSQL verifica la cadena de la CA y el nombre del servidor mediante `verify-full`. El caso TLS registra protocolo/cifrado y debe rechazar conexión en claro, CA ajena y nombre incorrecto. MySQL no incorpora una comprobación TLS en esta versión; el enunciado exige al menos una conexión y se cubre en PostgreSQL.

`pgcrypto` cifra `usuarios.email_enc` en PostgreSQL con una clave distinta de las contraseñas. Se compara el descifrado correcto y el fallo con una clave incorrecta. Esto no cifra el volumen completo, ni el email de MySQL, ni todas las copias. El contenedor administrativo efímero `tools` necesita las claves para inicializar y verificar; no representa una aplicación de producción separada de sus administradores.

PostgreSQL registra conexiones y consultas que superan el umbral configurado; no se instala `pgaudit`. MySQL usa los registros general y lento. El caso F4 genera consultas sintéticas marcadas para demostrar presencia real del evento; no convierte estos registros en una auditoría completa ni resistente a manipulaciones.

## Secretos, copias y publicación

Las contraseñas administrativas y de aplicación se generan de forma independiente en `.secrets/`; la clave `field_key` y la clave privada de CA también permanecen fuera del código. El certificado del servidor es local, no emitido por una CA pública. La CA ajena empleada en la prueba negativa es un certificado público de prueba y su clave temporal se elimina.

El contexto de construcción se limita con `.dockerignore` a fuentes y esquemas necesarios. `make check-repo` busca rutas privadas, claves PEM y valores secretos conocidos en archivos distribuibles o versionados; no audita todo el historial Git. `make package` aplica una lista positiva de código/documentación y excluye claves, dumps, logs y estado de ejecución.

**Antes de compartir evidencias, revisa su contenido.** La redacción automática conoce las claves de esta instalación, pero no garantiza reconocer cualquier dato añadido manualmente. Las copias se conservan localmente con permisos restrictivos y no se adjuntan al ZIP de fuentes. El plan de recuperación y sus límites se describen en `docs/PLAN_RECUPERACION.md`.

## Si vuelve a fallar

No borres los volúmenes. Revisa primero el mensaje final y `evidence/<escenario>/failure.json`, el log de la etapa y `services.log`. Si `make doctor` indica que no llega al motor, abre Docker Desktop y espera a que esté disponible. Si el fallo ocurre después del arranque, conserva toda la carpeta de evidencias del intento para diferenciar autenticación, TLS, configuración o disponibilidad.

El informe solo debe sustituir los resultados pendientes cuando existan estas evidencias reales. Las instrucciones para seleccionar capturas y contrastar la rúbrica están en `docs/RUBRICA_Y_EVIDENCIAS.md`.
