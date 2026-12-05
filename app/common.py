"""Conexiones fijas a servicios Docker del laboratorio; no acepta hosts externos."""
from pathlib import Path
import os
import psycopg2
import pymysql
from evidence import MARKER

MODE = os.environ.get("MODE", "vulnerable")
if MODE not in {"vulnerable", "secure"}:
    raise ValueError("MODE debe ser vulnerable o secure")
SECURE = MODE == "secure"

def secret(name):
    return (Path("/run/secrets") / name).read_text().strip()

def pg_kwargs(user="root", db="tienda", ssl=True):
    if user not in {"root", "app"} or db not in {"tienda", "tienda_restore"}:
        raise ValueError("Solo identidades y bases del laboratorio")
    values = {"host":"postgres", "port":5432, "dbname":db,
              "user":"app_lab" if user == "app" else "postgres",
              "connect_timeout":5, "application_name":MARKER,
              "sslmode":"disable", "passfile":"/dev/null"}
    if SECURE:
        values["password"] = secret("pg_app" if user == "app" else "pg_admin")
        if ssl:
            values.update(sslmode="verify-full", sslrootcert="/certs/ca.crt")
    return values

def pg(user="root", db="tienda", ssl=True):
    return psycopg2.connect(**pg_kwargs(user, db, ssl))

def mysql(user="root", db="tienda", password_override=None):
    if user not in {"root", "app"} or db not in {"tienda", "tienda_restore"}:
        raise ValueError("Solo identidades y bases del laboratorio")
    password = "" if not SECURE else secret("mysql_app" if user == "app" else "mysql_admin")
    if password_override is not None:
        password = password_override
    return pymysql.connect(host="mysql", port=3306,
                           user="app_lab" if user == "app" else "root",
                           password=password, database=db, autocommit=True,
                           connect_timeout=5, read_timeout=10, write_timeout=10,
                           charset="utf8mb4")
