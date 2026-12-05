"""SQL con concatenación deliberadamente insegura: SOLO en este laboratorio."""

def select_users(conn, name):
    sql=f"SELECT id,nombre FROM usuarios WHERE nombre='{name}'"
    with conn.cursor() as c:
        c.execute(sql)
        return c.fetchall()

def insert_note(conn, message, priority):
    sql=f"INSERT INTO notas(mensaje,prioridad) VALUES ('{message}', {priority})"
    with conn.cursor() as c: c.execute(sql)
    conn.commit()
