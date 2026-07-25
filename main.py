"""
Password Vault
Author: Omar Zid
Entry point. Opens the lock screen, then the vault.
"""
import tkinter as tk

from gui import VaultGUI


def main():
    root = tk.Tk()
    app = VaultGUI(root)
    try:
        root.mainloop()
    finally:
        app.vault.close()


if __name__ == "__main__":
    main()
