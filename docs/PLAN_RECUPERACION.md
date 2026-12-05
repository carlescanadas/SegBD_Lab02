# Plan de respaldo y recuperación del laboratorio

## Objetivo y alcance

Conservar una copia consistente de `tienda` en ambos motores y demostrar que su restauración reproduce los datos originales. La prueba usa datos sintéticos y una base destino separada, `tienda_restore`, dentro del proyecto Docker protegido. Solo ese destino de restauración se reemplaza en cada comprobación.

`pg_dump -Fc` produce una copia lógica PostgreSQL. `mysqldump --single-transaction --set-gtid-purged=OFF` realiza la copia MySQL sobre las tablas InnoDB usadas por el laboratorio. Las aplicaciones deben permanecer sin escrituras durante la comparación posterior, para que original y copia representen el mismo estado observado.

## Política propuesta

Ejecutar `make backup` al terminar cada ensayo protegido y antes de modificar el esquema. La distribución actual mantiene los dumps más recientes en `backups/`; no automatiza una retención histórica ni una copia externa. Si se necesitara una política de explotación, habría que añadir cifrado integral de los dumps, copias fuera del host, retención definida y comprobaciones periódicas de recuperación.

Los objetivos de punto y tiempo de recuperación (RPO/RTO) no se fijan como garantías en este laboratorio. La fecha del dump permite describir qué estado se recupera, y `recovery-operation.json` registra el tiempo observado de copia/restauración/verificación. Una medida local aislada no demuestra tiempos garantizados ante una avería.

## Procedimiento verificable

1. Confirmar que el escenario protegido responde y conservar su `run_id`.
2. Generar los dos dumps con permisos de archivo restrictivos; registrar fecha, tamaño y SHA-256.
3. Restaurar en `tienda_restore`, sin sobrescribir `tienda`.
4. Comparar por tabla el recuento y una representación canónica ordenada por `id`; calcular SHA-256 de original y destino.
5. Registrar PASS únicamente si coinciden las cuatro tablas (`usuarios` y `notas` de ambos motores). Conservar FAIL y diagnóstico si cualquier etapa falla.

La huella del dump permite verificar el archivo disponible frente al manifiesto. La comparación de datos demuestra equivalencia de las filas verificadas; no acredita por sí sola integridad de todos los objetos del servidor.

## Material necesario y límites

La recuperación del email cifrado requiere conservar `field_key` mediante una copia privada distinta de los dumps. La restauración PostgreSQL se realiza con `--no-owner --no-acl`; los roles y permisos se gestionan mediante los scripts y no se consideran recuperados por el dump. Las cuentas MySQL tampoco se exportan como parte de `tienda`.

Las copias en el mismo ordenador no cubren la pérdida del host, del volumen físico, de las claves o de los archivos de instalación. El esquema protegido, la PKI y los secretos deben preservarse si se pretende reconstruir la instalación completa. No se publica ninguno de estos materiales privados en el repositorio.

## Referencias

PostgreSQL Global Development Group. (s. f.). *pg_dump*. https://www.postgresql.org/docs/15/app-pgdump.html

PostgreSQL Global Development Group. (s. f.). *pg_restore*. https://www.postgresql.org/docs/15/app-pgrestore.html

Oracle. (s. f.). *mysqldump — A database backup program*. https://dev.mysql.com/doc/refman/8.0/en/mysqldump.html
