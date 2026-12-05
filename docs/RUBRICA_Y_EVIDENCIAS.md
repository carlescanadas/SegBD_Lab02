# Actividad 2 · Matriz de evaluación y evidencias

Fuente principal: `gciber06_act2_def.docx` aportado por el estudiante.
**No supone que los casos ya se hayan ejecutado.** Sólo se marcarán completados con los archivos reales de una instalación.

| Criterio | Puntos | Lo que debe verificarse | Evidencia a presentar |
|---|---:|---|---|
| Entorno y datos | 1,5 | PG, MySQL, tres usuarios ficticios, CRUD de notas | docker ps, resumen F1-PG/MY y respuesta de consultas |
| Ataques | 2 | SQLi SELECT/INSERT en ambos, PG trust y root MySQL vacío en baseline | F2-PG/MY-SELECT/INSERT/AUTH, captura antes/después |
| Contramedidas | 2 | consultas parametrizadas, tipos, app_lab DML mínimo, puertos DB ocultos | scripts `seguro.py` y F3-PG/MY-RBAC, `host_checks.json` y `docker compose ps` |
| Auditoría/TLS y at-rest | 1,5 | logs nativos PG/MySQL, TLS verificado PG, pgcrypto con clave fuera de Git | F4-PG-TLS, F4-LOGS, F5-PGCRYPTO, host_checks.json y logs redactados |
| Informe/evidencias | 3 | PDF 10–15 págs., figuras legibles, fecha/pie, trazabilidad y restauración | capturas, summary.json V/S, recovery.json, commit y README |

## Seis capturas de alta prioridad

1. Puertos/servicios en el baseline y protegido, sin datos reales.
2. SQLi SELECT con la entrada, número de filas y rechazo por parametrización.
3. SQLi INSERT con la fila inesperada y rechazo en seguro.
4. Conexión directa sin contraseña + denegación RBAC de app_lab.
5. TLS PostgreSQL (`pg_stat_ssl`) y cifrado pgcrypto (valor hex y descifrado correcto, **sin revelar la clave**).
6. Backups/restore con comparación de recuentos y SHA-256.

**No incluir `.secrets/`, `certs/`, `backups/` o logs sin revisar en un ZIP público.** Los logs pueden contener valores introducidos durante la ejecución. El PDF debe incluir solo las capturas necesarias y el resto en un archivo de evidencias separado revisado.

## Puntos que no deben sobreafirmarse

- `pgaudit` no está instalado: se verifican `log_connections` y registros MySQL general/slow, lo que satisface la alternativa de logging prevista, pero no una auditoría completa de sentencias.
- TLS probado en PostgreSQL, no en MySQL; basta una conexión según el enunciado.
- pgcrypto cifra el campo elegido, no el volumen ni todas las copias.
- Backups en el mismo host; no constituyen un plan de recuperación ante desastres.
- Ensayo autocontenido **solo tras ejecución real**: las pruebas estáticas no demuestran que PG/MySQL hayan arrancado.

## Vídeo opcional (≤5 min)

En orden: 30 s de arquitectura y alcance; 60 s de baseline y SQLi SELECT/INSERT; 75 s de defensa y RBAC; 55 s de TLS y cifrado; 40 s de recuperación; 20 s de cierre. Se puede omitir: el informe y las evidencias escritas son obligatorios.

## Evidencia reproducible de esta revisión

`summary.json` contiene 8 casos vulnerables o 13 protegidos. `host_checks.json` añade 2 comprobaciones de red en vulnerable y 5 en protegido (red de ambos motores y marcador en los tres registros de auditoría). `metadata.json` identifica la ejecución mediante `run_id`, fechas UTC, versiones, commit cuando existe Git y SHA-256 de las fuentes. `files.sha256` permite comprobar los archivos frente al manifiesto.

La restauración registra un `backup_id` propio en `backup-manifest.json`, `recovery.json` y `recovery-operation.json`. Una nueva copia empieza como RUNNING y cualquier error se conserva como FAIL; un PASS de una copia anterior no valida un intento nuevo. `make report` rechaza códigos de salida no cero, IDs mezclados o resultados incompletos.

Los 25 tests sin Docker comprueban regresiones y configuración; **no puntúan como ensayos de ataques, TLS, auditoría o restauración contra motores reales**. El informe debe identificar por separado el registro fallido aportado, esta validación de fuentes y la ejecución de integración pendiente.
