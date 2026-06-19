import sqlite3
import os

db_path = os.path.join('instance', 'database.db')
conn = sqlite3.connect(db_path)
cursor = conn.cursor()

cols = [row[1] for row in cursor.execute("PRAGMA table_info(complaint)")]
if 'investigator' not in cols:
    cursor.execute("ALTER TABLE complaint ADD COLUMN investigator VARCHAR(100) DEFAULT 'Unassigned'")
    conn.commit()
    print("Column investigator added successfully.")
else:
    print("Column already exists, nothing to do.")

conn.close()