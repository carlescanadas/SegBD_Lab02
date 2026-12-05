# Incidencia de arranque y correcciones

Fecha de revisión del registro aportado: **5 de diciembre de 2026**. La línea `Last login` del terminal no se utiliza como fecha de ejecución de los ensayos. El registro no incluye resultados de la suite PostgreSQL/MySQL.

## Observado en el Mac

Al principio, `make doctor` no pudo acceder al motor Docker. En un intento posterior sí informó Docker Compose 2.5.0, Python 3.14.7, OpenSSL 4.1.0 y arquitectura `arm64`. A continuación se descargaron imágenes, se crearon ambos contenedores vulnerables y se construyó la imagen de herramientas. El bloqueo final fue:

```text
Error response from daemon: unable to find group 0  # herramienta administrativa efímera; la identidad SQL app sí es de privilegios mínimos: no matching entries in group file
make: *** [demo] Error 1
```

El Dockerfile incluía un comentario al final de la instrucción `USER 0:0`. Docker interpretó ese texto como parte del identificador de grupo. La revisión mueve el comentario a su propia línea y mantiene `USER 0:0` sin texto adicional. La construcción de una imagen puede finalizar aunque una identidad de usuario/grupo inválida impida ejecutar después el contenedor.

No se atribuye el fallo a ARM64, a las credenciales de GitHub ni a los datos del estudiante. El error pertenece al paquete de laboratorio anterior.

## Detectado al revisar el código

Las sentencias MySQL de creación y modificación de `app_lab` contenían el host literal `'%'` y parámetros `%s` en la misma cadena. Al aplicar la interpolación del controlador, el porcentaje del host debía escaparse como `'%%'`. Esta corrección se ha comprobado mediante una regresión aislada del formateo utilizado por el controlador. **No es un segundo error observado en la ejecución del Mac**, porque el intento se detuvo antes de esa etapa.

También se han corregido pruebas que podían aceptar cualquier `OperationalError` como una defensa válida. La revisión exige errores propios de autenticación o TLS; un timeout, fallo DNS o motor detenido no puede producir un PASS de esos controles.

## Comprobaciones de la revisión

Se validó la sintaxis de Python, Bash y YAML; se ejecutaron pruebas unitarias/conductuales y una generación/verificación real de certificados en un directorio temporal. La prueba de diagnóstico usa un Docker simulado para acreditar únicamente que el orquestador conserva los logs y devuelve un código de error.

No hay motor Docker disponible en el entorno de revisión. **La construcción y ejecución completa de los servicios de esta versión están pendientes en el Mac.** No se incorporan PASS de integración ni capturas reconstruidas al paquete.

## Referencias técnicas

Docker, Inc. (s. f.). *Dockerfile reference: Format y USER*. https://docs.docker.com/reference/dockerfile/

PyMySQL. (s. f.). *Cursor objects: execute y mogrify*. https://pymysql.readthedocs.io/en/latest/modules/cursors.html
