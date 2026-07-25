from crypto import VaultCrypto, WrongMasterPassword
from database import VaultDatabase
from generator import PasswordGenerator


class ValidationError(Exception):
    """Raised when a field on an entry is not acceptable."""
    pass


class Entry:
    """One credential, already decrypted. What the GUI works with."""

    def __init__(self, entry_id, site, username, password, notes=""):
        self.id = entry_id
        self.site = site
        self.username = username
        self.password = password
        self.notes = notes

    def __repr__(self):
        return f"Entry({self.id}, {self.site!r}, {self.username!r})"


class Vault:
    """
    The class everything else talks to. Holds the database and the crypto,
    and makes sure a password is never written to disk in plain text.
    """

    def __init__(self, db_path="vault.db"):
        self.db = VaultDatabase(db_path)
        self.generator = PasswordGenerator()
        self.crypto = None          # set after unlock()

    # --- locking ----------------------------------------------------------

    @property
    def is_locked(self):
        return self.crypto is None

    def is_new_vault(self):
        return not self.db.is_initialised()

    def create(self, master_password):
        """First run. Pick a salt, store the verifier, unlock."""
        if self.db.is_initialised():
            raise ValidationError("This vault already has a master password.")
        self._check_master(master_password)
        salt = VaultCrypto.new_salt()
        crypto = VaultCrypto(master_password, salt)
        self.db.save_meta(salt, crypto.make_verifier())
        self.crypto = crypto

    def unlock(self, master_password):
        salt, verifier = self.db.load_meta()
        if salt is None:
            raise ValidationError("This vault has not been set up yet.")
        crypto = VaultCrypto(master_password, salt)
        crypto.check(verifier)      # raises WrongMasterPassword if not
        self.crypto = crypto

    def lock(self):
        self.crypto = None

    def _require_unlocked(self):
        if self.is_locked:
            raise ValidationError("The vault is locked.")

    @staticmethod
    def _check_master(password):
        if password is None or len(password) < 8:
            raise ValidationError("Master password must be at least 8 characters.")

    # --- validation -------------------------------------------------------

    @staticmethod
    def _clean(name, value, required=True, max_len=200):
        v = "" if value is None else str(value).strip()
        if required and not v:
            raise ValidationError(f"{name} cannot be empty")
        if len(v) > max_len:
            raise ValidationError(f"{name} is too long (max {max_len})")
        return v

    # --- CRUD -------------------------------------------------------------

    def add(self, site, username, password, notes=""):
        self._require_unlocked()
        site = self._clean("site", site)
        username = self._clean("username", username)
        if not password:
            raise ValidationError("password cannot be empty")
        notes = self._clean("notes", notes, required=False, max_len=1000)

        entry_id = self.db.add_entry(
            site, username, self.crypto.encrypt(password), notes
        )
        return Entry(entry_id, site, username, password, notes)

    def get(self, entry_id):
        self._require_unlocked()
        row = self.db.get_entry(entry_id)
        if row is None:
            return None
        return self._to_entry(row)

    def all(self):
        self._require_unlocked()
        return [self._to_entry(r) for r in self.db.all_entries()]

    def search(self, term):
        self._require_unlocked()
        term = "" if term is None else str(term).strip()
        if not term:
            return []
        return [self._to_entry(r) for r in self.db.search_entries(term)]

    def update(self, entry_id, site=None, username=None, password=None, notes=None):
        self._require_unlocked()
        existing = self.get(entry_id)
        if existing is None:
            raise ValidationError(f"no entry with id {entry_id}")

        site = self._clean("site", site if site is not None else existing.site)
        username = self._clean(
            "username", username if username is not None else existing.username
        )
        new_password = password if password else existing.password
        notes = self._clean(
            "notes", notes if notes is not None else existing.notes,
            required=False, max_len=1000,
        )

        self.db.update_entry(
            entry_id, site, username, self.crypto.encrypt(new_password), notes
        )
        return Entry(entry_id, site, username, new_password, notes)

    def delete(self, entry_id):
        self._require_unlocked()
        if self.db.get_entry(entry_id) is None:
            raise ValidationError(f"no entry with id {entry_id}")
        self.db.delete_entry(entry_id)

    def count(self):
        return self.db.count()

    # --- backup -----------------------------------------------------------

    def export_encrypted(self, path):
        """
        Write every entry to a file that is itself encrypted with the same
        master key. Opening it in Notepad shows nothing useful, which is the
        point of a backup you might email to yourself.
        """
        self._require_unlocked()
        lines = ["site\tusername\tpassword\tnotes"]
        for e in self.all():
            notes = e.notes.replace("\t", " ").replace("\n", " ")
            lines.append(f"{e.site}\t{e.username}\t{e.password}\t{notes}")
        blob = self.crypto.encrypt("\n".join(lines))
        with open(path, "wb") as f:
            f.write(blob)
        return path

    def import_encrypted(self, path):
        """Read back a file made by export_encrypted. Returns the plain text."""
        self._require_unlocked()
        with open(path, "rb") as f:
            blob = f.read()
        return self.crypto.decrypt(blob)

    # --- helpers ----------------------------------------------------------

    def _to_entry(self, row):
        return Entry(
            row["id"],
            row["site"],
            row["username"],
            self.crypto.decrypt(row["password"]),
            row["notes"] or "",
        )

    def close(self):
        self.db.close()
