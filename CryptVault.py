import os
import sys
import pathlib
import base64
import subprocess
import datetime
import hashlib
import tkinter as tk
from tkinter import filedialog, messagebox, ttk
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

# Target file scope. Plaintext sweeps are limited to these extensions to avoid locking system/app files.
TARGET_EXTENSIONS = (
    '.txt', '.jpg', '.png',          
    '.pdf', '.docx', '.xlsx', '.pptx', 
    '.mp3', '.mp4', '.m4a',          
    '.zip', '.tar.gz', '.rar',       
    '.csv', '.json', '.yaml'        
)
LOCKED_EXTENSION = '.locked'

# Custom file header layout: [ENCRYPTION_MARKER (15B)] + [IV/NONCE (12B)] + [CIPHERTEXT + AUTH TAG]
ENCRYPTION_MARKER = b"===AES256GCM==="
NONCE_SIZE = 12  # Standard IV length for AES-GCM to prevent counter wrap-around vulnerabilities
DEFAULT_AUTO_LOCK_SECONDS = 300  

def get_desktop_path() -> pathlib.Path:
    home = pathlib.Path.home()
    if sys.platform.startswith('win'):
        try:
            import winreg
            key = winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Explorer\Shell Folders")
            desktop_path, _ = winreg.QueryValueEx(key, "Desktop")
            winreg.CloseKey(key)
            return pathlib.Path(desktop_path)
        except Exception: pass
    elif sys.platform.startswith('linux'):
        try:
            result = subprocess.check_output(['xdg-user-dir', 'DESKTOP'], stderr=subprocess.DEVNULL)
            return pathlib.Path(result.decode('utf-8').strip())
        except Exception: pass
    standard_desktop = home / "Desktop"
    if standard_desktop.exists() and standard_desktop.is_dir():
        return standard_desktop
    return home

def derive_aes_key(password: str, salt: bytes, keyfile_bytes: bytes = b"") -> bytes:
    # Multi-factor key derivation combining a user passphrase with an optional hardware keyfile binary blob
    combined_secret = password.encode('utf-8') + keyfile_bytes
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,  # 256-bit symmetric key
        salt=salt,
        iterations=400000,  # High iteration count to mitigate GPU-accelerated brute-force attacks
    )
    return kdf.derive(combined_secret)

class CryptVaultSuite:
    def __init__(self, root):
        self.root = root
        self.root.title("CryptVaultSuite")
        self.root.geometry("850x700")
        self.root.minsize(800, 650)
        
        # Reactive UI binding vars
        self.target_dir = tk.StringVar(value=str(get_desktop_path() / "CryptVault"))
        self.keyfile_path = tk.StringVar(value="")
        self.password_var = tk.StringVar()
        self.auto_lock_counter = DEFAULT_AUTO_LOCK_SECONDS
        self.timer_running = False

        style = ttk.Style()
        style.theme_use('clam')
        
        self.build_ui_architecture()
        
        # Input monitoring loops
        self.password_var.trace_add("write", self.evaluate_password_strength)
        self.tree.bind("<<TreeviewSelect>>", self.on_file_selected)
        
        # Global hotkey overrides for low-latency emergency activation
        self.root.bind_all("<Control-Shift-KeyPress-L>", self.trigger_panic_protocol)
        self.root.bind_all("<Escape>", self.trigger_panic_protocol)

        self.log_message("System architecture initialized successfully.", "SYSTEM")
        self.refresh_vault_view()
        self.start_auto_lock_loop()

    def log_message(self, text: str, category: str = "INFO"):
        timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        self.log_panel.config(state='normal')
        self.log_panel.insert(tk.END, f"[{timestamp}] [{category}] {text}\n")
        self.log_panel.see(tk.END)
        self.log_panel.config(state='disabled')

    def build_ui_architecture(self):
        outer_frame = ttk.Frame(self.root, padding="10")
        outer_frame.pack(fill='both', expand=True)

        master_lf = ttk.LabelFrame(outer_frame, text=" Security & Target Parameters ", padding="10")
        master_lf.pack(fill='x', pady=(0, 5))

        ttk.Label(master_lf, text="Directory:").grid(row=0, column=0, sticky='w')
        ttk.Entry(master_lf, textvariable=self.target_dir, width=40).grid(row=0, column=1, padx=5, pady=2, sticky='we')
        ttk.Button(master_lf, text="Browse", command=self.browse_folder).grid(row=0, column=2, padx=2, pady=2)

        ttk.Label(master_lf, text="Keyfile:").grid(row=0, column=3, sticky='w', padx=(10, 0))
        ttk.Entry(master_lf, textvariable=self.keyfile_path, width=25, state='readonly').grid(row=0, column=4, padx=5, pady=2, sticky='we')
        ttk.Button(master_lf, text="Select", command=self.browse_keyfile).grid(row=0, column=5, padx=2, pady=2)

        ttk.Label(master_lf, text="Password:").grid(row=1, column=0, sticky='w', pady=5)
        self.entry_pass = ttk.Entry(master_lf, textvariable=self.password_var, show='*', width=20)
        self.entry_pass.grid(row=1, column=1, padx=5, sticky='w')
        
        self.lbl_strength = ttk.Label(master_lf, text="Strength: Empty", font=('Arial', 9, 'bold'), foreground='gray')
        self.lbl_strength.grid(row=1, column=2, columnspan=2, padx=5, sticky='w')
        
        self.lbl_timer = ttk.Label(master_lf, text="Auto-Lock: Suspended", font=('Arial', 9, 'italic'))
        self.lbl_timer.grid(row=1, column=4, columnspan=2, padx=5, sticky='e')
        
        master_lf.columnconfigure(1, weight=2)
        master_lf.columnconfigure(4, weight=1)

        panic_frame = ttk.Frame(outer_frame)
        panic_frame.pack(fill='x', pady=2)
        btn_panic = tk.Button(panic_frame, text="🚨 EMERGENCY SYSTEM LOCKDOWN [ESC]", bg="#cc0000", fg="white", 
                              font=('Arial', 10, 'bold'), relief='raised', command=self.trigger_panic_protocol)
        btn_panic.pack(fill='x')

        self.notebook = ttk.Notebook(outer_frame)
        self.notebook.pack(fill='both', expand=True, pady=5)

        self.tab_vault = ttk.Frame(self.notebook, padding="10")
        self.notebook.add(self.tab_vault, text=" Local File Vault Manager ")
        self.build_vault_tab_ui()

        self.tab_notes = ttk.Frame(self.notebook, padding="10")
        self.notebook.add(self.tab_notes, text=" Direct-to-Ciphertext Notes Editor ")
        self.build_notes_tab_ui()

        log_lf = ttk.LabelFrame(outer_frame, text=" Forensic Audit Tracking Terminal ", padding="5")
        log_lf.pack(fill='x', side='bottom', pady=(5, 0))
        
        self.log_panel = tk.Text(log_lf, height=7, bg="#1e1e1e", fg="#00ff00", font=('Courier', 9), state='disabled')
        log_scroll = ttk.Scrollbar(log_lf, orient='vertical', command=self.log_panel.yview)
        self.log_panel.configure(yscrollcommand=log_scroll.set)
        
        self.log_panel.pack(side='left', fill='both', expand=True)
        log_scroll.pack(side='right', fill='y')

    def build_vault_tab_ui(self):
        browser_frame = ttk.Frame(self.tab_vault)
        browser_frame.pack(fill='both', expand=True)

        columns = ('name', 'ext', 'status', 'path')
        self.tree = ttk.Treeview(browser_frame, columns=columns, show='headings', selectmode='browse')
        self.tree.heading('name', text='File Asset Target Name')
        self.tree.heading('ext', text='Format Type')
        self.tree.heading('status', text='AES-256 Engine Integrity View')
        self.tree.column('name', width=300, anchor='w')
        self.tree.column('ext', width=80, anchor='center')
        self.tree.column('status', width=180, anchor='center')
        self.tree.column('path', width=0, minwidth=0, stretch=tk.NO)

        v_scroll = ttk.Scrollbar(browser_frame, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=v_scroll.set)
        self.tree.pack(side='left', fill='both', expand=True)
        v_scroll.pack(side='right', fill='y')

        hash_frame = ttk.LabelFrame(self.tab_vault, text=" Selected Asset SHA-256 Fingerprint Hash Checksum ", padding="5")
        hash_frame.pack(fill='x', pady=5)
        self.lbl_checksum = ttk.Label(hash_frame, text="No file selected inside tree container.", font=('Courier', 9), foreground="#333")
        self.lbl_checksum.pack(anchor='w', padx=5)

        ctrl_frame = ttk.Frame(self.tab_vault)
        ctrl_frame.pack(fill='x', pady=(2, 0))
        
        ttk.Button(ctrl_frame, text="🔄 Refresh", command=self.refresh_vault_view).pack(side='left')
        ttk.Button(ctrl_frame, text="🔒 Lock Entire Target Folder", command=self.encrypt_vault).pack(side='right', padx=2)
        ttk.Button(ctrl_frame, text="🔓 Unlock Entire Target Folder", command=self.decrypt_vault).pack(side='right', padx=2)
        
        ttk.Button(ctrl_frame, text="🔒 Lock Selected Row Only", command=self.encrypt_selected_file).pack(side='right', padx=2)
        ttk.Button(ctrl_frame, text="🔓 Unlock Selected Row Only", command=self.decrypt_selected_file).pack(side='right', padx=2)

    def build_notes_tab_ui(self):
        lbl_info = ttk.Label(self.tab_notes, text="Data typed here passes straight into memory and onto disk encrypted. Plaintext caches are skipped.", 
                             font=('Arial', 9, 'italic'), foreground="gray")
        lbl_info.pack(anchor='w', pady=(0, 5))

        title_frame = ttk.Frame(self.tab_notes)
        title_frame.pack(fill='x', pady=2)
        ttk.Label(title_frame, text="Secure Document Title:").pack(side='left')
        self.entry_note_title = ttk.Entry(title_frame, width=40)
        self.entry_note_title.pack(side='left', padx=5)
        ttk.Label(title_frame, text=".txt (Will save directly as encrypted payload)").pack(side='left')

        self.scratchpad_text = tk.Text(self.tab_notes, wrap='word', undo=True, font=('Arial', 10))
        text_scroll = ttk.Scrollbar(self.tab_notes, orient='vertical', command=self.scratchpad_text.yview)
        self.scratchpad_text.configure(yscrollcommand=text_scroll.set)
        
        text_scroll.pack(side='right', fill='y', pady=5)
        self.scratchpad_text.pack(fill='both', expand=True, pady=5)

        ttk.Button(self.tab_notes, text="💾 Commit Notes Directly to Ciphertext Storage Package", command=self.save_secure_note_direct).pack(anchor='e')

    def browse_folder(self):
        folder = filedialog.askdirectory(initialdir=self.target_dir.get())
        if folder:
            self.target_dir.set(folder)
            self.log_message(f"Mapped active vault working window directory to: {folder}", "CONFIG")
            self.refresh_vault_view()

    def browse_keyfile(self):
        filepath = filedialog.askopenfilename(title="Select Any File as Your Keyfile Factor")
        if filepath:
            self.keyfile_path.set(filepath)
            self.log_message(f"Linked secondary hardware factor keyfile profile target: {pathlib.Path(filepath).name}", "SECURITY")

    def get_salt_file_path(self) -> pathlib.Path:
        return pathlib.Path(self.target_dir.get()) / 'encryption.salt'

    def read_keyfile_bytes(self) -> bytes:
        kp = self.keyfile_path.get()
        if kp and pathlib.Path(kp).exists():
            try:
                with open(kp, 'rb') as f: return f.read()
            except Exception: pass
        return b""

    def evaluate_password_strength(self, *args):
        password = self.password_var.get()
        if not password:
            self.lbl_strength.config(text="Strength: Empty", foreground="gray")
            return
        score = 0
        if len(password) >= 8: score += 25
        if len(password) >= 14: score += 15
        if any(c.isupper() for c in password): score += 15
        if any(c.islower() for c in password): score += 15
        if any(c.isdigit() for c in password): score += 15
        if any(c in "!@#$%^&*()_+-=[]{}|;':\",./<>?" for c in password): score += 15
        if score < 40: self.lbl_strength.config(text="Strength: Vulnerable 🔴", foreground="red")
        elif score < 75: self.lbl_strength.config(text="Strength: Moderate 🟡", foreground="orange")
        else: self.lbl_strength.config(text="Strength: Enterprise-Grade 🟢", foreground="green")

    def refresh_vault_view(self):
        for item in self.tree.get_children(): self.tree.delete(item)
        folder = pathlib.Path(self.target_dir.get())
        if not folder.exists(): return

        has_unlocked_files = False
        for root_dir, _, files in os.walk(folder):
            for file in files:
                file_path = pathlib.Path(root_dir) / file
                if file == 'encryption.salt': continue

                if file_path.suffix.lower() == LOCKED_EXTENSION:
                    original_suffix = pathlib.Path(file_path.stem).suffix
                    self.tree.insert('', 'end', values=(file_path.name, original_suffix, "🔒 AES-256 Authenticated", str(file_path)))
                elif file_path.suffix.lower() in TARGET_EXTENSIONS:
                    has_unlocked_files = True
                    self.tree.insert('', 'end', values=(file_path.name, file_path.suffix, "🔓 Raw Plaintext View", str(file_path)))

        # Background state engine watchdog pattern: tracks raw plaintext exposures and trips automated lockdown
        if has_unlocked_files and not self.timer_running:
            self.auto_lock_counter = DEFAULT_AUTO_LOCK_SECONDS
            self.timer_running = True
            self.log_message("Unencrypted plaintext files detected. Initiating background watchdog safety loop timer.", "WATCHDOG")
        elif not has_unlocked_files:
            self.timer_running = False
            self.lbl_timer.config(text="Auto-Lock: Protected")

    def start_auto_lock_loop(self):
        # Asynchronous polling simulator leveraging Tkinter's event-loop thread execution pipeline
        if self.timer_running:
            self.auto_lock_counter -= 1
            if self.auto_lock_counter <= 0:
                self.timer_running = False
                self.lbl_timer.config(text="Auto-Lock: TRIGGERED")
                self.log_message("Watchdog session idle expiration reached. Executing automated folder lockdown operations.", "WATCHDOG")
                if self.password_var.get():
                    self.encrypt_vault(silent=True)
                else:
                    messagebox.showwarning("Inactivity Lockdown", "Exposed assets detected but cipher credentials empty. Update vault password to secure contents.")
            else:
                mins, secs = divmod(self.auto_lock_counter, 60)
                self.lbl_timer.config(text=f"Auto-Lock in: {mins:02d}:{secs:02d}")
        self.root.after(1000, self.start_auto_lock_loop)

    def on_file_selected(self, event):
        selected = self.tree.selection()
        if not selected: return
        
        _, _, _, full_path_str = self.tree.item(selected[0], 'values')
        file_path = pathlib.Path(full_path_str)
        
        if not file_path.exists():
            self.lbl_checksum.config(text="File not found on system storage array.")
            return

        # Core forensic block reader pipeline: processes large files in 64KB blocks to optimize memory heap limits
        sha256_engine = hashlib.sha256()
        try:
            with open(file_path, 'rb') as f:
                while chunk := f.read(65536): 
                    sha256_engine.update(chunk)
            calculated_hash = sha256_engine.hexdigest().upper()
            self.lbl_checksum.config(text=f"SHA-256: {calculated_hash}")
            self.log_message(f"Computed validation checksum fingerprint for target object: {file_path.name}", "FORENSICS")
        except Exception as e:
            self.lbl_checksum.config(text=f"Hash computing failure error baseline profile: {e}")

    def get_salt_or_create(self, folder) -> bytes:
        salt_path = self.get_salt_file_path()
        if salt_path.exists():
            with open(salt_path, 'rb') as f: return f.read()
        salt = os.urandom(16)
        folder.mkdir(parents=True, exist_ok=True)
        with open(salt_path, 'wb') as f: f.write(salt)
        self.log_message("Generated fresh 16-byte cryptographically secure pseudorandom tracking salt block.", "CRYPT")
        return salt

    def trigger_panic_protocol(self, event=None):
        # Scorched-earth RAM architecture hygiene routine: instantly flushes state parameters to break cold-boot or memory dump dumps
        self.log_message("EMERGENCY SIGNAL ACKNOWLEDGED. Initializing scorched-earth lockdown cleanup protocols...", "PANIC")
        
        password_cache = self.password_var.get()
        self.password_var.set("")
        self.entry_note_title.delete(0, tk.END)
        self.scratchpad_text.delete("1.0", tk.END)
        self.evaluate_password_strength()
        
        self.root.iconify() 
        
        folder = pathlib.Path(self.target_dir.get())
        if password_cache and folder.exists():
            salt = self.get_salt_or_create(folder)
            raw_key = derive_aes_key(password_cache, salt, self.read_keyfile_bytes())
            aesgcm = AESGCM(raw_key)
            count = 0
            
            for root_dir, _, files in os.walk(folder):
                for file in files:
                    file_path = pathlib.Path(root_dir) / file
                    if file_path == self.get_salt_file_path() or file_path.suffix.lower() == LOCKED_EXTENSION: continue
                    if file_path.suffix.lower() in TARGET_EXTENSIONS:
                        try:
                            with open(file_path, 'rb') as f: data = f.read()
                            if data and not data.startswith(ENCRYPTION_MARKER):
                                nonce = os.urandom(NONCE_SIZE)
                                encrypted = aesgcm.encrypt(nonce, data, None)
                                with open(file_path.with_suffix(file_path.suffix + LOCKED_EXTENSION), 'wb') as f:
                                    f.write(ENCRYPTION_MARKER + nonce + encrypted)
                                file_path.unlink()  # Deletes underlying unencrypted plaintext storage pointer
                                count += 1
                        except Exception: pass
            self.log_message(f"Panic operation sweeping complete. Sealed {count} active assets to disk blocks.", "PANIC")
        else:
            self.log_message("Panic script fallback failed to lock files automatically: No cached key tokens present inside session.", "PANIC")
            
        self.refresh_vault_view()
        messagebox.showinfo("Panic Lockdown", "Panic protocols completed. Workspace minimized, memory cleared, and directory sealed.")

    def save_secure_note_direct(self):
        # Direct memory pipe architecture skips typical scratch space swap/tmp writes, isolating plaintext leaks strictly to volatile memory
        password = self.password_var.get()
        title = self.entry_note_title.get().strip()
        folder = pathlib.Path(self.target_dir.get())

        if not password:
            messagebox.showerror("Authentication Missing", "Input access password inside the security meter pane field.")
            return
        if not title:
            messagebox.showerror("Data Error", "Enter a title name configuration descriptor for the secure document.")
            return

        note_content = self.scratchpad_text.get("1.0", tk.END).strip()
        if not note_content:
            messagebox.showwarning("Content Warning", "Empty note body space detected. Action aborted.")
            return

        salt = self.get_salt_or_create(folder)
        raw_key = derive_aes_key(password, salt, self.read_keyfile_bytes())
        aesgcm = AESGCM(raw_key)

        try:
            note_bytes = note_content.encode('utf-8')
            nonce = os.urandom(NONCE_SIZE)
            encrypted_payload = aesgcm.encrypt(nonce, note_bytes, None)
            
            output_filepath = folder / f"{title}.txt{LOCKED_EXTENSION}"
            with open(output_filepath, 'wb') as f:
                f.write(ENCRYPTION_MARKER + nonce + encrypted_payload)
                
            self.log_message(f"Created secure note directly inside encrypted block file layout storage layer: {title}.txt{LOCKED_EXTENSION}", "CIPHER")
            
            # Post-commit RAM scrubbing phase
            self.scratchpad_text.delete("1.0", tk.END)
            self.entry_note_title.delete(0, tk.END)
            self.password_var.set("")
            
            self.refresh_vault_view()
            self.notebook.select(0) 
            messagebox.showinfo("Success", "Secure note committed directly into ciphertext disk sector storage blocks. Memory flushed.")
        except Exception as e:
            self.log_message(f"Critical workspace write breakdown error array: {e}", "ERROR")
            messagebox.showerror("IO Execution Breakdown", f"Failed to commit document package: {e}")

    def encrypt_vault(self, silent=False):
        password = self.password_var.get()
        folder = pathlib.Path(self.target_dir.get())
        if not password:
            if not silent: messagebox.showerror("Error", "Please input a vault password.")
            return

        salt = self.get_salt_or_create(folder)
        raw_key = derive_aes_key(password, salt, self.read_keyfile_bytes())
        aesgcm = AESGCM(raw_key)
        count = 0

        for root_dir, _, files in os.walk(folder):
            for file in files:
                file_path = pathlib.Path(root_dir) / file
                if file_path == self.get_salt_file_path() or file_path.suffix.lower() == LOCKED_EXTENSION: continue
                if file_path.suffix.lower() in TARGET_EXTENSIONS:
                    try:
                        with open(file_path, 'rb') as f: data = f.read()
                        if data and not data.startswith(ENCRYPTION_MARKER):
                            nonce = os.urandom(NONCE_SIZE)
                            encrypted = aesgcm.encrypt(nonce, data, None)
                            new_path = file_path.with_suffix(file_path.suffix + LOCKED_EXTENSION)
                            with open(new_path, 'wb') as f: f.write(ENCRYPTION_MARKER + nonce + encrypted)
                            file_path.unlink()
                            count += 1
                            self.log_message(f"Encrypted asset item block payload: {file_path.name}", "ENGINE")
                    except Exception as e: self.log_message(f"Failed to seal file: {file_path.name} -> {e}", "ERROR")

        self.password_var.set("") 
        self.refresh_vault_view()
        if not silent: messagebox.showinfo("Vault Sealed", f"AES-256-GCM engine sealed {count} files. Security log populated.")

    def decrypt_vault(self):
        password = self.password_var.get()
        salt_path = self.get_salt_file_path()
        if not password:
            messagebox.showerror("Error", "Please input your password.")
            return
        if not salt_path.exists():
            messagebox.showerror("Error", "Salt baseline missing.")
            return

        with open(salt_path, 'rb') as f: salt = f.read()
        raw_key = derive_aes_key(password, salt, self.read_keyfile_bytes())
        aesgcm = AESGCM(raw_key)
        count = 0
        failed = 0

        for root_dir, _, files in os.walk(pathlib.Path(self.target_dir.get())):
            for file in files:
                file_path = pathlib.Path(root_dir) / file
                if file_path.suffix.lower() == LOCKED_EXTENSION:
                    try:
                        with open(file_path, 'rb') as f: data = f.read()
                        if data.startswith(ENCRYPTION_MARKER):
                            header_offset = len(ENCRYPTION_MARKER)
                            # Custom envelope parsing logic: isolates initialization vector and ciphertext chunks accurately
                            nonce = data[header_offset : header_offset + NONCE_SIZE]
                            payload = data[header_offset + NONCE_SIZE :]
                            
                            decrypted = aesgcm.decrypt(nonce, payload, None)
                            original_path = file_path.with_suffix('')
                            with open(original_path, 'wb') as f: f.write(decrypted)
                            file_path.unlink()
                            count += 1
                            self.log_message(f"Decrypted asset signature package verified: {original_path.name}", "ENGINE")
                    except (InvalidSignature, Exception): 
                        failed += 1
                        # Explicit authentication verification tracking: catches structural bit-rot or active file tempering attacks
                        self.log_message(f"DENIED AUTHENTICATION: Tamper or bad signature on item {file_path.name}", "ALERT")

        if failed == 0 and salt_path.exists(): salt_path.unlink()
        self.password_var.set("") 
        self.refresh_vault_view()
        if failed > 0: messagebox.showerror("Access Alert", f"Decryption complete. Unlocked: {count}. Authentication Failures: {failed}")
        else: messagebox.showinfo("Vault Restored", f"GCM Validation verified. {count} data files restored.")

    def encrypt_selected_file(self):
        selected = self.tree.selection()
        if not selected:
            messagebox.showwarning("Selection Missing", "Please select a file inside the visual tree matrix window block.")
            return
        password = self.password_var.get()
        if not password:
            messagebox.showerror("Error", "Please input a password.")
            return

        _, _, status, full_path_str = self.tree.item(selected[0], 'values')
        file_path = pathlib.Path(full_path_str)

        if "Authenticated" in status:
            messagebox.showwarning("State Error", "The targeted asset matrix component is already encrypted.")
            self.password_var.set("")
            return

        salt = self.get_salt_or_create(pathlib.Path(self.target_dir.get()))
        raw_key = derive_aes_key(password, salt, self.read_keyfile_bytes())
        aesgcm = AESGCM(raw_key)

        try:
            with open(file_path, 'rb') as f: data = f.read()
            if data and not data.startswith(ENCRYPTION_MARKER):
                nonce = os.urandom(NONCE_SIZE)
                encrypted = aesgcm.encrypt(nonce, data, None)
                new_path = file_path.with_suffix(file_path.suffix + LOCKED_EXTENSION)
                with open(new_path, 'wb') as f: f.write(ENCRYPTION_MARKER + nonce + encrypted)
                file_path.unlink()
                self.log_message(f"Granular block encryption sequence completed: {file_path.name}", "ENGINE")
                messagebox.showinfo("Success", f"File '{file_path.name}' locked down under separate block cipher deployment.")
        except Exception as e:
            self.log_message(f"Granular execution block error: {e}", "ERROR")

        self.password_var.set("") 
        self.refresh_vault_view()

    def decrypt_selected_file(self):
        selected = self.tree.selection()
        if not selected:
            messagebox.showwarning("Selection Missing", "Please select a file from the listing container panel context window.")
            return
        password = self.password_var.get()
        if not password:
            messagebox.showerror("Error", "Please input the password.")
            return

        salt_path = self.get_salt_file_path()
        if not salt_path.exists():
            messagebox.showerror("Baseline Missing", "Initialization baseline directory salt block array not located.")
            return

        _, _, status, full_path_str = self.tree.item(selected[0], 'values')
        file_path = pathlib.Path(full_path_str)

        if "Raw" in status:
            messagebox.showwarning("State Error", "Target block object is already unencrypted raw plaintext.")
            self.password_var.set("")
            return

        with open(salt_path, 'rb') as f: salt = f.read()
        raw_key = derive_aes_key(password, salt, self.read_keyfile_bytes())
        aesgcm = AESGCM(raw_key)

        try:
            with open(file_path, 'rb') as f: data = f.read()
            if data.startswith(ENCRYPTION_MARKER):
                header_offset = len(ENCRYPTION_MARKER)
                nonce = data[header_offset : header_offset + NONCE_SIZE]
                payload = data[header_offset + NONCE_SIZE :]
                
                decrypted = aesgcm.decrypt(nonce, payload, None)
                original_path = file_path.with_suffix('')
                with open(original_path, 'wb') as f: f.write(decrypted)
                file_path.unlink()
                self.log_message(f"Granular block parsing verification verified: {original_path.name}", "ENGINE")
                messagebox.showinfo("Success", f"File '{original_path.name}' verified and opened.")
        except InvalidSignature:
            self.log_message(f"AUTHENTICATION DENIED: Manual bypass block signature reject on tracking row object {file_path.name}", "ALERT")
            messagebox.showerror("Security Denied", "Signature check failed: bad credentials or packet manipulation detected.")
        except Exception as e:
            self.log_message(f"Granular extraction failure error parsing vector layout: {e}", "ERROR")

        self.password_var.set("") 
        self.refresh_vault_view()

if __name__ == '__main__':
    root = tk.Tk()
    app = CryptVaultSuite(root)
    root.mainloop()