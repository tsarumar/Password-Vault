import tkinter as tk
from tkinter import filedialog, messagebox, simpledialog, ttk

from vault import Vault, ValidationError
from crypto import WrongMasterPassword


class VaultGUI:
    """Tkinter front-end. Starts on the lock screen, then shows the entry list."""

    def __init__(self, root, db_path="vault.db"):
        self.root = root
        self.root.title("Password Vault")
        self.root.geometry("760x540")
        self.root.minsize(640, 460)

        self.vault = Vault(db_path)
        self.status_var = tk.StringVar(value="Locked.")
        self._reveal = {}   # entry id -> True if the password is currently shown

        self._build_lock_screen()

    # --- lock screen ------------------------------------------------------

    def _clear(self):
        for widget in self.root.winfo_children():
            widget.destroy()

    def _build_lock_screen(self):
        self._clear()
        frame = tk.Frame(self.root)
        frame.place(relx=0.5, rely=0.45, anchor="center")

        new_vault = self.vault.is_new_vault()
        heading = "Create a master password" if new_vault else "Enter master password"
        tk.Label(frame, text="Password Vault", font=("Segoe UI", 20, "bold")).pack(pady=(0, 4))
        tk.Label(frame, text=heading, fg="#555").pack(pady=(0, 14))

        self.master_var = tk.StringVar()
        entry = tk.Entry(frame, textvariable=self.master_var, show="*", width=32,
                         font=("Segoe UI", 11))
        entry.pack(pady=4)
        entry.focus_set()

        if new_vault:
            tk.Label(frame, text="Confirm", fg="#555").pack(pady=(10, 2))
            self.confirm_var = tk.StringVar()
            tk.Entry(frame, textvariable=self.confirm_var, show="*", width=32,
                     font=("Segoe UI", 11)).pack(pady=4)
            tk.Label(frame, text="At least 8 characters. There is no way to reset it.",
                     fg="#a33", font=("Segoe UI", 8)).pack(pady=(6, 0))

        action = self._create_vault if new_vault else self._unlock_vault
        btn = tk.Button(frame, text="Create vault" if new_vault else "Unlock",
                        width=18, bg="#1b6e7e", fg="white", command=action)
        btn.pack(pady=16)
        self.root.bind("<Return>", lambda _e: action())

        tk.Label(self.root, textvariable=self.status_var, anchor="w",
                 bd=1, relief="sunken").pack(fill="x", side="bottom")

    def _create_vault(self):
        pw = self.master_var.get()
        confirm = self.confirm_var.get()
        if pw != confirm:
            messagebox.showerror("Vault", "The two passwords do not match.")
            return
        try:
            self.vault.create(pw)
        except ValidationError as e:
            messagebox.showerror("Vault", str(e))
            return
        self.status_var.set("Vault created and unlocked.")
        self._build_main_screen()

    def _unlock_vault(self):
        try:
            self.vault.unlock(self.master_var.get())
        except (WrongMasterPassword, ValidationError) as e:
            messagebox.showerror("Vault", str(e))
            return
        self.status_var.set(f"Unlocked. {self.vault.count()} entr(ies).")
        self._build_main_screen()

    # --- main screen ------------------------------------------------------

    def _build_main_screen(self):
        self._clear()
        self.root.unbind("<Return>")

        # search bar
        top = tk.Frame(self.root)
        top.pack(fill="x", padx=10, pady=8)
        tk.Label(top, text="Search:").pack(side="left")
        self.search_var = tk.StringVar()
        search_entry = tk.Entry(top, textvariable=self.search_var)
        search_entry.pack(side="left", fill="x", expand=True, padx=6)
        search_entry.bind("<KeyRelease>", lambda _e: self._refresh_list())
        tk.Button(top, text="Clear", command=self._clear_search).pack(side="left")

        # buttons
        bar = tk.Frame(self.root)
        bar.pack(fill="x", padx=10, pady=(0, 6))
        tk.Button(bar, text="Add", width=11, bg="#2e7d32", fg="white",
                  command=self._add_dialog).pack(side="left", padx=2)
        tk.Button(bar, text="Edit", width=11, command=self._edit_dialog).pack(side="left", padx=2)
        tk.Button(bar, text="Delete", width=11, bg="#c62828", fg="white",
                  command=self._delete_selected).pack(side="left", padx=2)
        tk.Button(bar, text="Show / hide", width=12,
                  command=self._toggle_reveal).pack(side="left", padx=2)
        tk.Button(bar, text="Copy password", width=14,
                  command=self._copy_password).pack(side="left", padx=2)
        tk.Button(bar, text="Export backup", width=14,
                  command=self._export).pack(side="right", padx=2)
        tk.Button(bar, text="Lock", width=8, command=self._lock).pack(side="right", padx=2)

        # table
        cols = ("id", "site", "username", "password", "notes")
        self.tree = ttk.Treeview(self.root, columns=cols, show="headings", height=15)
        for col, width, anchor in (
            ("id", 45, "center"), ("site", 170, "w"), ("username", 170, "w"),
            ("password", 170, "w"), ("notes", 180, "w"),
        ):
            self.tree.heading(col, text=col.capitalize())
            self.tree.column(col, width=width, anchor=anchor)
        self.tree.pack(fill="both", expand=True, padx=10, pady=(0, 6))
        self.tree.bind("<Double-1>", lambda _e: self._toggle_reveal())

        scroll = ttk.Scrollbar(self.tree, orient="vertical", command=self.tree.yview)
        scroll.pack(side="right", fill="y")
        self.tree.configure(yscrollcommand=scroll.set)

        tk.Label(self.root, textvariable=self.status_var, anchor="w",
                 bd=1, relief="sunken").pack(fill="x", side="bottom")

        self._refresh_list()

    # --- list -------------------------------------------------------------

    def _refresh_list(self):
        for item in self.tree.get_children():
            self.tree.delete(item)
        term = self.search_var.get().strip()
        entries = self.vault.search(term) if term else self.vault.all()
        for e in entries:
            shown = e.password if self._reveal.get(e.id) else "*" * 10
            notes = e.notes if len(e.notes) <= 30 else e.notes[:27] + "..."
            self.tree.insert("", "end", iid=str(e.id),
                             values=(e.id, e.site, e.username, shown, notes))
        self.status_var.set(f"{len(entries)} entr(ies) shown, {self.vault.count()} total.")

    def _clear_search(self):
        self.search_var.set("")
        self._refresh_list()

    def _selected_id(self):
        sel = self.tree.selection()
        if not sel:
            messagebox.showinfo("Vault", "Pick an entry from the list first.")
            return None
        return int(sel[0])

    def _toggle_reveal(self):
        entry_id = self._selected_id()
        if entry_id is None:
            return
        self._reveal[entry_id] = not self._reveal.get(entry_id, False)
        self._refresh_list()
        self.tree.selection_set(str(entry_id))

    def _copy_password(self):
        entry_id = self._selected_id()
        if entry_id is None:
            return
        entry = self.vault.get(entry_id)
        self.root.clipboard_clear()
        self.root.clipboard_append(entry.password)
        self.status_var.set(f"Password for {entry.site} copied to clipboard.")

    # --- add / edit -------------------------------------------------------

    def _add_dialog(self):
        self._entry_dialog("Add entry", None)

    def _edit_dialog(self):
        entry_id = self._selected_id()
        if entry_id is None:
            return
        self._entry_dialog("Edit entry", self.vault.get(entry_id))

    def _entry_dialog(self, title, existing):
        win = tk.Toplevel(self.root)
        win.title(title)
        win.geometry("420x300")
        win.transient(self.root)
        win.grab_set()

        site_var = tk.StringVar(value=existing.site if existing else "")
        user_var = tk.StringVar(value=existing.username if existing else "")
        pass_var = tk.StringVar(value=existing.password if existing else "")
        notes_var = tk.StringVar(value=existing.notes if existing else "")

        def row(label, var, show=None, r=0):
            tk.Label(win, text=label, width=10, anchor="w").grid(
                row=r, column=0, padx=10, pady=8, sticky="w")
            e = tk.Entry(win, textvariable=var, width=32, show=show)
            e.grid(row=r, column=1, padx=(0, 10), pady=8, sticky="we")
            return e

        row("Site", site_var, r=0)
        row("Username", user_var, r=1)
        row("Password", pass_var, r=2)
        row("Notes", notes_var, r=3)

        def fill_generated():
            pass_var.set(self.vault.generator.generate(16))

        tk.Button(win, text="Generate", command=fill_generated).grid(
            row=4, column=1, sticky="w", padx=0, pady=4)

        def save():
            try:
                if existing:
                    self.vault.update(existing.id, site_var.get(), user_var.get(),
                                      pass_var.get(), notes_var.get())
                else:
                    self.vault.add(site_var.get(), user_var.get(),
                                   pass_var.get(), notes_var.get())
            except ValidationError as e:
                messagebox.showerror("Vault", str(e), parent=win)
                return
            win.destroy()
            self._refresh_list()

        btns = tk.Frame(win)
        btns.grid(row=5, column=0, columnspan=2, pady=16)
        tk.Button(btns, text="Save", width=12, bg="#1b6e7e", fg="white",
                  command=save).pack(side="left", padx=6)
        tk.Button(btns, text="Cancel", width=12, command=win.destroy).pack(side="left", padx=6)

        win.columnconfigure(1, weight=1)

    def _delete_selected(self):
        entry_id = self._selected_id()
        if entry_id is None:
            return
        entry = self.vault.get(entry_id)
        if not messagebox.askyesno("Delete", f"Delete the entry for {entry.site}?"):
            return
        try:
            self.vault.delete(entry_id)
        except ValidationError as e:
            messagebox.showerror("Vault", str(e))
            return
        self._reveal.pop(entry_id, None)
        self._refresh_list()

    # --- backup / lock ----------------------------------------------------

    def _export(self):
        path = filedialog.asksaveasfilename(
            title="Save encrypted backup",
            defaultextension=".txt",
            filetypes=[("Encrypted backup", "*.txt"), ("All files", "*.*")],
        )
        if not path:
            return
        try:
            self.vault.export_encrypted(path)
        except (OSError, ValidationError) as e:
            messagebox.showerror("Export", str(e))
            return
        self.status_var.set(f"Encrypted backup written to {path}")

    def _lock(self):
        self.vault.lock()
        self._reveal.clear()
        self.status_var.set("Locked.")
        self._build_lock_screen()
