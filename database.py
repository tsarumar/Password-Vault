import os
import sqlite3


class VaultDatabase:
    """
    Thin wrapper over the SQLite file. Two tables:

      meta     - one row holding the salt and the verifier token
      entries  - the credentials, with the password column stored encrypted

    This class does not know anything about encryption. It stores and returns
    whatever bytes it is given, which keeps the crypto in one place.
    """

    def __init__(self, path="vault.db"):
        self.path = path
        self.conn = sqlite3.connect(path)
        self.conn.row_factory = sqlite3.Row
        self._create_tables()

    def _create_tables(self):
        cur = self.conn.cursor()
        cur.execute("""
            CREATE TABLE IF NOT EXISTS meta (
                id       INTEGER PRIMARY KEY CHECK (id = 1),
                salt     BLOB NOT NULL,
                verifier BLOB NOT NULL
            )
        """)
        cur.execute("""
            CREATE TABLE IF NOT EXISTS entries (
                id       INTEGER PRIMARY KEY AUTOINCREMENT,
                site     TEXT NOT NULL,
                username TEXT NOT NULL,
                password BLOB NOT NULL,
                notes    TEXT DEFAULT ''
            )
        """)
        self.conn.commit()

    # --- meta / first run -------------------------------------------------

    def is_initialised(self):
        cur = self.conn.execute("SELECT COUNT(*) FROM meta")
        return cur.fetchone()[0] > 0

    def save_meta(self, salt, verifier):
        self.conn.execute(
            "INSERT OR REPLACE INTO meta (id, salt, verifier) VALUES (1, ?, ?)",
            (salt, verifier),
        )
        self.conn.commit()

    def load_meta(self):
        row = self.conn.execute("SELECT salt, verifier FROM meta WHERE id = 1").fetchone()
        if row is None:
            return None, None
        return row["salt"], row["verifier"]

    # --- entries ----------------------------------------------------------

    def add_entry(self, site, username, encrypted_password, notes=""):
        cur = self.conn.execute(
            "INSERT INTO entries (site, username, password, notes) VALUES (?, ?, ?, ?)",
            (site, username, encrypted_password, notes),
        )
        self.conn.commit()
        return cur.lastrowid

    def get_entry(self, entry_id):
        return self.conn.execute(
            "SELECT * FROM entries WHERE id = ?", (entry_id,)
        ).fetchone()

    def all_entries(self):
        return self.conn.execute(
            "SELECT * FROM entries ORDER BY site COLLATE NOCASE, username COLLATE NOCASE"
        ).fetchall()

    def search_entries(self, term):
        like = f"%{term}%"
        return self.conn.execute(
            "SELECT * FROM entries WHERE site LIKE ? OR username LIKE ? OR notes LIKE ?"
            " ORDER BY site COLLATE NOCASE",
            (like, like, like),
        ).fetchall()

    def update_entry(self, entry_id, site, username, encrypted_password, notes):
        self.conn.execute(
            "UPDATE entries SET site = ?, username = ?, password = ?, notes = ? WHERE id = ?",
            (site, username, encrypted_password, notes, entry_id),
        )
        self.conn.commit()

    def delete_entry(self, entry_id):
        self.conn.execute("DELETE FROM entries WHERE id = ?", (entry_id,))
        self.conn.commit()

    def count(self):
        return self.conn.execute("SELECT COUNT(*) FROM entries").fetchone()[0]

    # --- housekeeping -----------------------------------------------------

    def close(self):
        try:
            self.conn.close()
        except sqlite3.Error:
            pass
