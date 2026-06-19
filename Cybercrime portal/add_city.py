import sqlite3, os

db_path = os.path.join('instance', 'database.db')
conn = sqlite3.connect(db_path)
cursor = conn.cursor()

cols = [row[1] for row in cursor.execute("PRAGMA table_info(complaint)")]
if 'city' not in cols:
    cursor.execute("ALTER TABLE complaint ADD COLUMN city VARCHAR(100) DEFAULT 'Unknown'")
    conn.commit()
    print("City column added successfully.")
else:
    print("City column already exists.")

conn.close()