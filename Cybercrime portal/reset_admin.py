"""
Run this ONCE to reset the admin credentials.
Usage: python reset_admin.py
"""
from werkzeug.security import generate_password_hash
import sqlite3
import os

# Find the database
db_path = os.path.join('instance', 'database.db')
if not os.path.exists(db_path):
    db_path = 'database.db'

if not os.path.exists(db_path):
    print("ERROR: database.db not found. Make sure you run this from your project folder.")
    exit()

conn = sqlite3.connect(db_path)
cursor = conn.cursor()

# Check if admin table exists
cursor.execute("SELECT name FROM sqlite_master WHERE type='table' AND name='admin'")
if not cursor.fetchone():
    print("ERROR: 'admin' table not found in database.")
    conn.close()
    exit()

# Delete old admin and insert fresh one
cursor.execute("DELETE FROM admin WHERE username = 'admin'")
new_hash = generate_password_hash("admin123")
cursor.execute("INSERT INTO admin (username, password) VALUES (?, ?)", ("admin", new_hash))
conn.commit()
conn.close()

print("✅ Admin password reset successfully!")
print("   Username: admin")
print("   Password: admin123")
print("\nNow restart your Flask app and login.")