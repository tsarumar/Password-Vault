import os
import base64

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC


class WrongMasterPassword(Exception):
    """Raised when the master password does not unlock the vault."""
    pass


class VaultCrypto:
    """
    Turns the master password into a Fernet key and encrypts/decrypts with it.

    The master password itself is never stored. What gets stored is a random
    salt plus a small token that was encrypted with the derived key. On login
    we derive a key from whatever password was typed and try to decrypt that
    token. If it works, the password was right.
    """

    ITERATIONS = 390_000          # OWASP recommendation for PBKDF2-SHA256
    CHECK_VALUE = b"vault-ok"     # what the verifier token decrypts back to

    def __init__(self, master_password, salt):
        self.salt = salt
        self._fernet = Fernet(self._derive_key(master_password, salt))

    # --- key derivation ---------------------------------------------------

    @classmethod
    def _derive_key(cls, master_password, salt):
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            iterations=cls.ITERATIONS,
        )
        raw = kdf.derive(master_password.encode("utf-8"))
        # Fernet wants a url-safe base64 key, not raw bytes
        return base64.urlsafe_b64encode(raw)

    @staticmethod
    def new_salt():
        return os.urandom(16)

    # --- verifier ---------------------------------------------------------

    def make_verifier(self):
        """Encrypt the check value. Store this next to the salt."""
        return self._fernet.encrypt(self.CHECK_VALUE)

    def check(self, verifier):
        """Try to decrypt the stored verifier. Raises if the password is wrong."""
        try:
            if self._fernet.decrypt(verifier) != self.CHECK_VALUE:
                raise WrongMasterPassword("Master password is not correct.")
        except InvalidToken:
            raise WrongMasterPassword("Master password is not correct.")
        return True

    # --- the actual work --------------------------------------------------

    def encrypt(self, plaintext):
        if plaintext is None:
            plaintext = ""
        return self._fernet.encrypt(str(plaintext).encode("utf-8"))

    def decrypt(self, token):
        try:
            return self._fernet.decrypt(token).decode("utf-8")
        except InvalidToken:
            # Happens if the database was written with a different master password
            raise WrongMasterPassword("This entry cannot be decrypted with this password.")
