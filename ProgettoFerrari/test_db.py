"""Controlla la connessione al database e che lo schema sia completo.
Uso:  python test_db.py   (dalla cartella dove si trova app.py)
"""
import os
import pymysql
from database import connect_db

print("Parametri letti dal .env:")
print("  DB_HOST     =", os.getenv("DB_HOST", "(non impostato -> 127.0.0.1)"))
print("  DB_PORT     =", os.getenv("DB_PORT", "(non impostato -> 3306)"))
print("  DB_USER     =", os.getenv("DB_USER", "(non impostato -> root)"))
print("  DB_NAME     =", os.getenv("DB_NAME", "(non impostato -> progettoferrari)"))
print()

try:
    connection = connect_db()
except pymysql.MySQLError as error:
    print("CONNESSIONE FALLITA:", error)
    print("-> Controlla DB_HOST, DB_PORT, DB_USER, DB_PASSWORD e DB_NAME nel .env")
    print("   e che il server MySQL/MariaDB sia raggiungibile da questo computer.")
    raise SystemExit(1)

print("Connessione riuscita.\n")

required_tables = ["users", "products", "orders", "order_items",
                   "cart_items", "messages"]
required_columns = {"users": ["is_active"]}

with connection.cursor() as cursor:
    cursor.execute("SHOW TABLES")
    tables = [list(row.values())[0] for row in cursor.fetchall()]

    problems = 0

    for table in required_tables:
        if table in tables:
            print(f"OK       tabella {table}")
        else:
            problems += 1
            print(f"MANCA    tabella {table}  -> esegui migrazione.sql")

    for table, columns in required_columns.items():
        if table not in tables:
            continue
        cursor.execute(f"SHOW COLUMNS FROM {table}")
        existing = [row["Field"] for row in cursor.fetchall()]
        for column in columns:
            if column in existing:
                print(f"OK       colonna {table}.{column}")
            else:
                problems += 1
                print(f"MANCA    colonna {table}.{column}  -> esegui migrazione.sql")

connection.close()

print()
print("Tutto a posto." if not problems else f"Problemi trovati: {problems}")
