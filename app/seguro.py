"""SQL parametrizado y validación estricta del campo numérico."""
import re

def select_users(conn, name):
    if not isinstance(name,str) or len(name)>80: raise ValueError('Nombre inválido')
    with conn.cursor() as c:
        c.execute('SELECT id,nombre FROM usuarios WHERE nombre=%s',(name,))
        return c.fetchall()

def insert_note(conn, message, priority):
    if not isinstance(message,str) or len(message)>160: raise ValueError('Texto inválido')
    if not re.fullmatch('[1-5]',str(priority)): raise ValueError('Prioridad inválida')
    with conn.cursor() as c: c.execute('INSERT INTO notas(mensaje,prioridad) VALUES (%s,%s)',(message,int(priority)))
    conn.commit()
