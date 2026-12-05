-- Esquema deliberadamente inseguro para comparar el almacenamiento de email.
CREATE TABLE IF NOT EXISTS usuarios (id SERIAL PRIMARY KEY, nombre TEXT UNIQUE NOT NULL, email TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS notas (id SERIAL PRIMARY KEY, mensaje TEXT NOT NULL, prioridad INTEGER NOT NULL);
