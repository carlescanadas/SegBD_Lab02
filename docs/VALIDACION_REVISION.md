# Validación de fuentes del 5 de diciembre de 2026

## Resultado observado en el entorno de revisión

Se ejecutó `python3 -m unittest discover -s tests -v`: **25 pruebas, 25 correctas**. El entorno de esta comprobación dispone de Python 3.12.16 y OpenSSL 3.5.9. Estas versiones corresponden al entorno de revisión y no se atribuyen al Mac del estudiante.

Se analizaron sintácticamente los archivos Python con `ast.parse`, los scripts Bash con `bash -n` y los dos archivos Compose con un analizador YAML. `scripts/check_repo.py` terminó correctamente sobre la copia distribuible sin Git. El análisis YAML no equivale a `docker compose config` ejecutado con la versión del usuario.

## Qué cubren las regresiones

- El valor de `USER` del Dockerfile contiene únicamente la identidad `0:0`.
- La interpolación de las dos sentencias MySQL de cuenta conserva correctamente el host `%`.
- La aplicación segura enlaza valores a parámetros, conserva apóstrofos legítimos y rechaza tipos y prioridades no admitidos antes de enviar SQL.
- Un fallo de red, DNS, disponibilidad o CA no se confunde con un rechazo de autenticación; las negativas TLS se clasifican por su causa.
- El hash canónico detecta diferencias de contenido aunque coincida el número de filas y trata igual los datos binarios equivalentes.
- La preparación genera y valida certificados reales en un directorio temporal, conserva las mismas credenciales al repetirse y se detiene si falta un secreto de una instalación existente.
- Un Docker simulado permite comprobar que la orquestación conserva logs y código de error si no se inicia la suite, y que un fallo al lanzar el verificador de una nueva copia no reutiliza un PASS anterior.
- La distribución excluye estado privado y enlaces simbólicos, y la redacción elimina los secretos sintéticos utilizados por el test.

## Lo que sigue pendiente

En este entorno no están disponibles Docker, `psql` ni `mysqld`. No se ha construido de nuevo la imagen con un motor Docker real ni se han ejecutado los 8 casos vulnerables, los 13 protegidos, los 7 controles de host o las 4 comparaciones de restauración contra PostgreSQL/MySQL. No se incluyen resúmenes de integración, capturas de terminal reconstruidas ni certificados del entorno de prueba en el ZIP.

El siguiente paso verificable es actualizar las fuentes conservando el estado de la instalación del Mac y ejecutar `make doctor`, `make unit` y `make`. Solo sus archivos reales permiten cerrar los resultados del informe académico.
