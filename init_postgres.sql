-- Esquema PostgreSQL protegido: el campo email no se almacena en claro.
CREATE EXTENSION IF NOT EXISTS pgcrypto;
CREATE TABLE IF NOT EXISTS usuarios (id SERIAL PRIMARY KEY, nombre TEXT UNIQUE NOT NULL, email_enc BYTEA NOT NULL);
CREATE TABLE IF NOT EXISTS notas (id SERIAL PRIMARY KEY, mensaje TEXT NOT NULL, prioridad INTEGER NOT NULL);
