import os
import threading
import queue
import time
import re
import hashlib
import tkinter as tk
from tkinter import filedialog, messagebox, ttk
from tkinter.scrolledtext import ScrolledText
from datetime import datetime
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.exceptions import InvalidTag

# Optional libs
try:
    from PIL import Image, ImageTk, ImageFilter

    HAS_PIL = True
except Exception:
    HAS_PIL = False

try:
    from tkinterdnd2 import DND_FILES, TkinterDnD
    HAS_TKDN = True
except Exception:
    HAS_TKDN = False

# -----------------------------
# USER CUSTOMIZABLE SETTINGS
# -----------------------------
# --- [THEME TABDEELI 1: NAYI COLOR PALETTE] ---
# Colors (Modern "Slate" Theme)
PRIMARY_ACCENT = "#0078D4"   # Professional Blue
PRIMARY_HOVER = "#108EEA"    # Lighter blue for hover
SECOND_ACCENT = "#10B981"    # Success Green
SECOND_HOVER = "#20C991"     # Lighter green for hover
WARN_ACCENT = "#F59E0B"      # Warning Amber
WARN_HOVER = "#FBBF24"       # Lighter amber for hover
ERROR_ACCENT = "#EF4444"     # Error Red
ERROR_HOVER = "#F87171"      # Lighter red for hover

# Background Palette
BG_COLOR = "#1F2937"         # App Background (Dark Slate)
CARD_BG = "#374151"          # Card Background (Lighter Slate)
WIDGET_BG = "#4B5563"        # Textbox/Input Background
FG_COLOR = "#F9FAFB"         # Main Text Color (Almost White)
ENTRY_BG = "#4B5563"         # Entry Background
# --- [END THEME TABDEELI 1] ---

# Font settings
UI_FONT = ("Segoe UI", 10)
TITLE_FONT = ("Segoe UI", 16, "bold")
SMALL_FONT = ("Segoe UI", 9)

# Crypto constants
SALT_SIZE = 16
NONCE_SIZE = 12
TAG_SIZE = 16
ITERATIONS = 600000
HASH_BUFFER_SIZE = 64 * 1024   # 64 KB

# Branding
AUTHOR_LINE = "Developed by Zeeshan Ali — BSCS, COMSATS University Sahiwal"
ROLL_LINE = "Roll# SP24-BCS-051"
LOGO_PATH = "logo.png"   # <<< YEH LINE TABDEEL KI HAI. 'logo.png' file ko script ke folder mein rakhein.

# -----------------------------
# Crypto helpers
# -----------------------------

# --- [CRYPTO TABDEELI 1] ---
def derive_key(password: str, salt: bytes, keyfile_bytes: bytes = None) -> bytes:
    """
    Derives a 32-byte key.
    Combines password + keyfile_bytes (if provided) for derivation.
    """
    password_bytes = password.encode("utf-8")
    
    # Combine password and keyfile bytes to create the final secret
    if keyfile_bytes:
        secret = password_bytes + keyfile_bytes
    else:
        secret = password_bytes

    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=ITERATIONS,
        backend=default_backend()
    )
    # Derive the key from the combined secret
    return kdf.derive(secret)

# --- [CRYPTO TABDEELI 2] ---
def encrypt_stream(in_path: str, out_path: str, password: str, progress_callback=None, keyfile_bytes: bytes = None):
    salt = os.urandom(SALT_SIZE)
    # Pass keyfile_bytes to derive_key
    key = derive_key(password, salt, keyfile_bytes)
    nonce = os.urandom(NONCE_SIZE)

    encryptor = Cipher(algorithms.AES(key), modes.GCM(nonce), backend=default_backend()).encryptor()

    total = os.path.getsize(in_path)
    processed = 0
    with open(in_path, "rb") as fin, open(out_path, "wb") as fout:
        fout.write(salt)
        fout.write(nonce)
        while True:
            chunk = fin.read(HASH_BUFFER_SIZE)
            if not chunk:
                break
            ct = encryptor.update(chunk)
            if ct:
                fout.write(ct)
            processed += len(chunk)
            if progress_callback:
                progress_callback(processed, total)
        final = encryptor.finalize()
        if final:
            fout.write(final)
        tag = encryptor.tag
        fout.write(tag)
        if progress_callback:
            progress_callback(total, total)

# --- [CRYPTO TABDEELI 3] ---
def decrypt_stream(in_path: str, out_path: str, password: str, progress_callback=None, keyfile_bytes: bytes = None):
    total_size = os.path.getsize(in_path)
    if total_size <= (SALT_SIZE + NONCE_SIZE + TAG_SIZE):
        raise ValueError("Invalid encrypted file (file too small).")

    with open(in_path, "rb") as fin:
        salt = fin.read(SALT_SIZE)
        nonce = fin.read(NONCE_SIZE)

        fin.seek(-TAG_SIZE, os.SEEK_END)
        tag = fin.read(TAG_SIZE)

        fin.seek(SALT_SIZE + NONCE_SIZE)
        ciphertext_size = total_size - SALT_SIZE - NONCE_SIZE - TAG_SIZE

        # Pass keyfile_bytes to derive_key
        key = derive_key(password, salt, keyfile_bytes)
        decryptor = Cipher(algorithms.AES(key), modes.GCM(nonce, tag), backend=default_backend()).decryptor()

        processed = 0
        with open(out_path, "wb") as fout:
            while processed < ciphertext_size:
                read_size = min(HASH_BUFFER_SIZE, ciphertext_size - processed)
                chunk = fin.read(read_size)
                if not chunk:
                    break
                pt = decryptor.update(chunk)
                if pt:
                    fout.write(pt)
                processed += len(chunk)
                if progress_callback:
                    progress_callback(SALT_SIZE + NONCE_SIZE + processed, total_size)
            final = decryptor.finalize()
            if final:
                fout.write(final)
            if progress_callback:
                progress_callback(total_size, total_size)

def calculate_hash_file(file_path: str, progress_callback=None) -> str:
    if not os.path.isfile(file_path):
        raise FileNotFoundError("File not found.")
    sha = hashlib.sha256()
    total = os.path.getsize(file_path)
    processed = 0
    with open(file_path, "rb") as f:
        for block in iter(lambda: f.read(HASH_BUFFER_SIZE), b""):
            sha.update(block)
            processed += len(block)
            if progress_callback:
                progress_callback(processed, total)
    if progress_callback:
        progress_callback(total, total)
    return sha.hexdigest()

# -----------------------------
# UI Helpers
# -----------------------------
class Tooltip:
    """Simple tooltip for widgets."""
    def __init__(self, widget, text, delay=400):
        self.widget = widget
        self.text = text
        self.delay = delay
        self.after_id = None
        self.tip = None
        widget.bind("<Enter>", self._on_enter)
        widget.bind("<Leave>", self._on_leave)
        widget.bind("<ButtonPress>", self._on_leave)

    def _on_enter(self, _):
        self.after_id = self.widget.after(self.delay, self.show)

    def _on_leave(self, _=None):
        if self.after_id:
            self.widget.after_cancel(self.after_id)
            self.after_id = None
        self.hide()

    def show(self):
        if self.tip:
            return
        x, y, cx, cy = self.widget.bbox("insert") if hasattr(self.widget, "bbox") else (0,0,0,0)
        x = self.widget.winfo_rootx() + 20
        y = self.widget.winfo_rooty() + 20
        self.tip = tk.Toplevel(self.widget)
        self.tip.wm_overrideredirect(True)
        self.tip.wm_geometry(f"+{x}+{y}")
        label = tk.Label(self.tip, text=self.text, justify='left', background=WIDGET_BG, foreground=FG_COLOR, relief='solid', borderwidth=1, font=SMALL_FONT)
        label.pack(ipadx=6, ipady=4)

    def hide(self):
        if self.tip:
            try:
                self.tip.destroy()
            except Exception:
                pass
            self.tip = None

class RoundedButton(tk.Canvas):
    """Rounded button implemented on a Canvas for modern look."""
    def __init__(self, master, text, command=None, width=140, height=36, radius=10, bg=PRIMARY_ACCENT, hover=None, fg="white", font=UI_FONT):
        super().__init__(master, width=width, height=height, highlightthickness=0, bd=0, relief="flat", bg=master["bg"])
        self.width = width
        self.height = height
        self.radius = radius
        self.command = command
        self.bg = bg
        self.hover = hover or bg
        self.fg = fg
        self.font = font
        self.text = text
        self.enabled = True
        self._draw(self.bg)
        self.bind("<Button-1>", self._on_click)
        self.bind("<Enter>", self._on_enter)
        self.bind("<Leave>", self._on_leave)

    def _draw(self, fill):
        self.delete("all")
        w = self.width
        h = self.height
        r = self.radius
        # corners
        self.create_arc((0,0,2*r,2*r), start=90, extent=90, fill=fill, outline=fill)
        self.create_arc((w-2*r,0,w,2*r), start=0, extent=90, fill=fill, outline=fill)
        self.create_arc((0,h-2*r,2*r,h), start=180, extent=90, fill=fill, outline=fill)
        self.create_arc((w-2*r,h-2*r,w,h), start=270, extent=90, fill=fill, outline=fill)
        self.create_rectangle((r,0,w-r,h), fill=fill, outline=fill)
        self.create_rectangle((0,r,w,h-r), fill=fill, outline=fill)
        self.create_text(w/2, h/2, text=self.text, font=self.font, fill=self.fg)

    def _on_click(self, _):
        if self.enabled and self.command:
            self.command()

    def _on_enter(self, _):
        if self.enabled:
            self._draw(self.hover)

    def _on_leave(self, _):
        if self.enabled:
            self._draw(self.bg)

    def disable(self):
        self.enabled = False
        self._draw("#444444")

    def enable(self):
        self.enabled = True
        self._draw(self.bg)

    def set_text(self, text):
        self.text = text
        self._draw(self.bg)

# -----------------------------
# Main Application
# -----------------------------
class SecureBoxApp:
    def __init__(self, root):
        self.root = root
        self.root.title("Encryption / Decryption Project 051")
        
        try:
            self.root.tk.call('tk', 'scaling', 1.25)
        except Exception:
            pass
        self.center(880, 700)
        self.root.minsize(820, 560)

        # state
        self.selected_file_path = tk.StringVar()
        self.user_password = tk.StringVar()
        self.file_hash_text = tk.StringVar()
        self.entered_hash_text = tk.StringVar()
        self.selected_keyfile_path = tk.StringVar() # <<< [GUI TABDEELI 1]
        self.verify_status_text = tk.StringVar()
        self.verify_status_color = WIDGET_BG

        # threading queue
        self.q = queue.Queue()

        # build UI
        self.build_ui()

        # queue polling
        self.root.after(100, self._process_queue)

        # optional drag-drop
        self._setup_dragdrop()

    def center(self, w, h):
        sw = self.root.winfo_screenwidth(); sh = self.root.winfo_screenheight()
        x = int((sw - w) / 2); y = int((sh - h) / 2)
        self.root.geometry(f"{w}x{h}+{x}+{y}")

    def build_ui(self):
        pad = 14
        self.root.configure(bg=BG_COLOR)

        # --- [LAYOUT FIX 1] ---
        # Top bar
        top = tk.Frame(self.root, bg=BG_COLOR)
        top.pack(side="top", fill="x", padx=pad, pady=(pad, 8)) # Changed

        title = tk.Label(top, text="🔒 SECURE", font=TITLE_FONT, bg=BG_COLOR, fg=FG_COLOR)
        title.pack(side="left")

        top_right = tk.Frame(top, bg=BG_COLOR)
        top_right.pack(side="right")

        btn_theme = ttk.Button(top_right, text="Toggle Theme", command=self._toggle_theme)
        btn_theme.pack(side="right", padx=(8,0))
        Tooltip(btn_theme, "Toggle Light / Dark theme")

        btn_about = ttk.Button(top_right, text="About", command=self._show_about)
        btn_about.pack(side="right", padx=(0,8))
        Tooltip(btn_about, "About this app")

        # --- [LAYOUT FIX 2] ---
        # Footer
        footer = tk.Frame(self.root, bg=BG_COLOR)
        footer.pack(side="bottom", fill="x", padx=pad, pady=(0,8)) # Changed
        tk.Label(footer, text=f"{AUTHOR_LINE} • {ROLL_LINE}", bg=BG_COLOR, fg=FG_COLOR, font=SMALL_FONT).pack(side="left")

        # --- [LAYOUT FIX 3] ---
        # Main frames (Must be packed AFTER top and footer)
        main = tk.Frame(self.root, bg=BG_COLOR)
        main.pack(side="top", fill="both", expand=True, padx=pad, pady=(0,0)) # Changed

        left = tk.Frame(main, bg=BG_COLOR)
        left.pack(side="left", fill="both", expand=True, padx=(0,8))
        right = tk.Frame(main, bg=BG_COLOR, width=320)
        right.pack(side="right", fill="y", padx=(8,0))

        # Card: Encrypt/Decrypt
        card1 = tk.Frame(left, bg=CARD_BG)
        card1.pack(fill="x", pady=(0,12))
        card1.config(padx=12, pady=12)

        tk.Label(card1, text="Encrypt / Decrypt", bg=CARD_BG, fg=FG_COLOR, font=("Segoe UI", 12, "bold")).pack(anchor="w")

        file_row = tk.Frame(card1, bg=CARD_BG)
        file_row.pack(fill="x", pady=(8,6))
        self.file_entry = ttk.Entry(file_row, textvariable=self.selected_file_path)
        self.file_entry.pack(side="left", fill="x", expand=True)
        btn_browse = ttk.Button(file_row, text="Browse", command=self._select_file)
        btn_browse.pack(side="left", padx=(10,0))
        Tooltip(btn_browse, "Choose file to encrypt/decrypt")

        # File info small area
        info_row = tk.Frame(card1, bg=CARD_BG)
        info_row.pack(fill="x", pady=(6,6))
        self.lbl_file_info = tk.Label(info_row, text="No file selected", bg=CARD_BG, fg=FG_COLOR, font=SMALL_FONT, anchor="w", justify="left")
        self.lbl_file_info.pack(fill="x")

        # Password
        tk.Label(card1, text="Password", bg=CARD_BG, fg=FG_COLOR).pack(anchor="w", pady=(8,0))
        self.pwd_entry = ttk.Entry(card1, textvariable=self.user_password, show="*", font=UI_FONT)
        self.pwd_entry.pack(fill="x", pady=(4,6))
        self.pwd_strength_lbl = tk.Label(card1, text="Password Strength: N/A", bg=CARD_BG, fg=FG_COLOR, font=SMALL_FONT)
        self.pwd_strength_lbl.pack(anchor="w")
        self.user_password.trace_add("write", self._on_pwd_change)

        # --- [GUI TABDEELI 2: NAYA KEYFILE UI BLOCK] ---
        tk.Label(card1, text="Keyfile (Optional - Extra Security)", bg=CARD_BG, fg=FG_COLOR).pack(anchor="w", pady=(8,0))
        keyfile_row = tk.Frame(card1, bg=CARD_BG)
        keyfile_row.pack(fill="x", pady=(4,6))
        self.keyfile_entry = ttk.Entry(keyfile_row, textvariable=self.selected_keyfile_path)
        self.keyfile_entry.pack(side="left", fill="x", expand=True)
        btn_browse_keyfile = ttk.Button(keyfile_row, text="Browse Keyfile", command=self._select_keyfile)
        btn_browse_keyfile.pack(side="left", padx=(10,0))
        Tooltip(btn_browse_keyfile, "Optional: Select a file to use as a second security factor")
        # --- END TABDEELI 2 ---

        # Action buttons
        actions = tk.Frame(card1, bg=CARD_BG)
        actions.pack(fill="x", pady=(10,6))
        
        # --- [THEME TABDEELI 2: HOVER ADD KAREIN] ---
        self.btn_encrypt = RoundedButton(actions, text="Lock File", command=self._start_encrypt, bg=PRIMARY_ACCENT, hover=PRIMARY_HOVER)
        self.btn_encrypt.pack(side="left")
        Tooltip(self.btn_encrypt, "Encrypt selected file (AES-GCM streaming)")

        # --- [THEME TABDEELI 3: HOVER ADD KAREIN] ---
        self.btn_decrypt = RoundedButton(actions, text="Unlock File", command=self._start_decrypt, bg=SECOND_ACCENT, hover=SECOND_HOVER)
        self.btn_decrypt.pack(side="left", padx=(12,0))
        Tooltip(self.btn_decrypt, "Decrypt selected .sbox file")

        # Progress
        prog_row = tk.Frame(card1, bg=CARD_BG)
        prog_row.pack(fill="x", pady=(8,0))
        self.op_progress = ttk.Progressbar(prog_row, orient="horizontal", mode="determinate")
        self.op_progress.pack(fill="x")
        status_row = tk.Frame(card1, bg=CARD_BG)
        status_row.pack(fill="x", pady=(6,0))
        self.progress_label = tk.Label(status_row, text="Idle", bg=CARD_BG, fg=FG_COLOR)
        self.progress_label.pack(side="left")
        # small action: open output folder
        btn_open_out = ttk.Button(status_row, text="Open Output Folder", command=self._open_output_folder)
        btn_open_out.pack(side="right")
        Tooltip(btn_open_out, "Open folder containing last output file")

        # Card: Hashing
        card2 = tk.Frame(left, bg=CARD_BG)
        card2.pack(fill="x", pady=(0,12))
        card2.config(padx=12, pady=12)
        tk.Label(card2, text="Hashing Utilities", bg=CARD_BG, fg=FG_COLOR, font=("Segoe UI", 12, "bold")).pack(anchor="w")

        hash_ops = tk.Frame(card2, bg=CARD_BG)
        hash_ops.pack(fill="x", pady=(8,6))
        
        # --- [THEME TABDEELI 4: HOVER ADD KAREIN] ---
        self.btn_hash = RoundedButton(hash_ops, text="Calculate Hash", command=self._start_hash, bg=WARN_ACCENT, hover=WARN_HOVER)
        self.btn_hash.pack(side="left")
        Tooltip(self.btn_hash, "Calculate SHA-256 for selected file")

        self.hash_progress = ttk.Progressbar(hash_ops, orient="horizontal", mode="determinate")
        self.hash_progress.pack(side="left", fill="x", expand=True, padx=(12,0))

        tk.Label(card2, text="Calculated SHA-256:", bg=CARD_BG, fg=FG_COLOR).pack(anchor="w", pady=(8,4))
        self.hash_entry = ttk.Entry(card2, textvariable=self.file_hash_text, state="readonly")
        self.hash_entry.pack(fill="x")

        verify_row = tk.Frame(card2, bg=CARD_BG)
        verify_row.pack(fill="x", pady=(8,0))
        self.expected_hash_entry = ttk.Entry(verify_row, textvariable=self.entered_hash_text)
        self.expected_hash_entry.pack(side="left", fill="x", expand=True)
        
        # --- [THEME TABDEELI 5: HOVER ADD KAREIN] ---
        self.btn_verify = RoundedButton(verify_row, text="Verify", command=self._verify_hash, bg=ERROR_ACCENT, hover=ERROR_HOVER)
        self.btn_verify.pack(side="left", padx=(10,0))
        Tooltip(self.btn_verify, "Compare calculated hash with expected hash")

        # Verification status label (colored)
        self.verify_status_lbl = tk.Label(card2, text="", bg=CARD_BG, fg=FG_COLOR, font=("Segoe UI", 10, "bold"))
        self.verify_status_lbl.pack(anchor="w", pady=(8,0))

        # Right column: Log & About
        right_card = tk.Frame(right, bg=CARD_BG)
        right_card.pack(fill="both", expand=True)
        right_card.config(padx=12, pady=12)

        tk.Label(right_card, text="Status / Activity", bg=CARD_BG, fg=FG_COLOR, font=("Segoe UI", 12, "bold")).pack(anchor="w")
        
        # --- [LAYOUT FIX 4] ---
        self.status_textbox = ScrolledText(right_card, height=10, bg=WIDGET_BG, fg=FG_COLOR, relief="flat", font=UI_FONT) # Changed height=24 to height=10
        
        self.status_textbox.pack(fill="both", expand=True, pady=(8,6))
        self.status_textbox.configure(state="disabled")

        # --- Footer ko oopar move kar diya gaya hai (LAYOUT FIX 2) ---

        # shortcuts
        self.root.bind_all("<Control-e>", lambda e: self._start_encrypt())
        self.root.bind_all("<Control-d>", lambda e: self._start_decrypt())
        self.root.bind_all("<Control-h>", lambda e: self._start_hash())

        # last output path tracking
        self._last_output_dir = os.path.expanduser("~")

    # -----------------------------
    # UI small helpers
    # -----------------------------
    def log(self, msg):
        ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        self.status_textbox.configure(state="normal")
        self.status_textbox.insert("end", f"[{ts}] {msg}\n")
        self.status_textbox.see("end")
        self.status_textbox.configure(state="disabled")

    def _select_file(self):
        path = filedialog.askopenfilename()
        if path:
            self.selected_file_path.set(path)
            self.file_hash_text.set("")
            self.entered_hash_text.set("")
            self._update_file_info(path)
            self.log(f"Selected: {os.path.basename(path)}")

    # --- [GUI TABDEELI 3: NAYA HELPER FUNCTION] ---
    def _select_keyfile(self):
        path = filedialog.askopenfilename()
        if path:
            self.selected_keyfile_path.set(path)
            self.log(f"Keyfile Selected: {os.path.basename(path)}")
    # --- END TABDEELI 3 ---

    def _update_file_info(self, path):
        try:
            st = os.stat(path)
            size = st.st_size
            mtime = datetime.fromtimestamp(st.st_mtime).strftime("%Y-%m-%d %H:%M:%S")
            ext = os.path.splitext(path)[1] or "<no ext>"
            human = self._human_readable_size(size)
            txt = f"{os.path.basename(path)} • {human} • {ext} • Modified: {mtime}"
            self.lbl_file_info.config(text=txt)
        except Exception as e:
            self.lbl_file_info.config(text="Unable to read file info")
            self.log(f"File info error: {e}")

    def _human_readable_size(self, n):
        for unit in ['B','KB','MB','GB','TB']:
            if n < 1024:
                return f"{n:.1f}{unit}"
            n /= 1024
        return f"{n:.1f}PB"

    def _on_pwd_change(self, *args):
        p = self.user_password.get()
        if not p:
            self.pwd_strength_lbl.config(text="Password Strength: N/A")
            return
        score = 0
        if len(p) >= 8: score += 1
        if re.search(r"[A-Z]", p): score += 1
        if re.search(r"[a-z]", p): score += 1
        if re.search(r"[0-9]", p): score += 1
        if re.search(r"[!@#$%^&*(),.?\":{}|<>]", p): score += 1
        txt = "Weak" if score <= 2 else ("Medium" if score <= 4 else "Strong")
        self.pwd_strength_lbl.config(text=f"Password Strength: {txt}")

    def _toggle_theme(self):
        # Simple theme toggle: swap between dark and light-ish (override some colors)
        global BG_COLOR, CARD_BG, WIDGET_BG, FG_COLOR
        if BG_COLOR == "#1F2937": # Changed to new theme color
            BG_COLOR = "#F7F9FC"; CARD_BG = "#FFFFFF"; WIDGET_BG = "#F0F2F6"; FG_COLOR = "#111214"
        else:
            BG_COLOR = "#1F2937"; CARD_BG = "#374151"; WIDGET_BG = "#4B5563"; FG_COLOR = "#F9FAFB"
        # reconfigure basic bg/fg of main widgets
        self.root.configure(bg=BG_COLOR)
        # Rebuild minimal appearance: update bg of key frames & text areas
        # (for simplicity, refresh label colors and status textbox)
        for widget in [self.lbl_file_info, self.pwd_strength_lbl, self.progress_label, self.verify_status_lbl]:
            widget.configure(bg=CARD_BG, fg=FG_COLOR)
        self.status_textbox.configure(bg=WIDGET_BG, fg=FG_COLOR)

    def _show_about(self):
        top = tk.Toplevel(self.root)
        top.title("About")
        top.geometry("480x220")
        top.configure(bg=BG_COLOR)
        left = tk.Frame(top, bg=BG_COLOR)
        left.pack(side="left", padx=16, pady=16)
        right = tk.Frame(top, bg=BG_COLOR)
        right.pack(side="left", fill="both", expand=True, padx=8, pady=16)
        if HAS_PIL and LOGO_PATH and os.path.exists(LOGO_PATH):
            try:
                img = Image.open(LOGO_PATH)
                img = img.resize((96,96), Image.Resampling.LANCZOS)
                photo = ImageTk.PhotoImage(img)
                lbl_img = tk.Label(left, image=photo, bg=BG_COLOR)
                lbl_img.image = photo
                lbl_img.pack()
            except Exception:
                tk.Label(left, text="🔐", font=("Segoe UI", 28), bg=BG_COLOR, fg=FG_COLOR).pack()
        else:
            tk.Label(left, text="🔐", font=("Segoe UI", 28), bg=BG_COLOR, fg=FG_COLOR).pack()
        tk.Label(right, text=AUTHOR_LINE, font=("Segoe UI", 11, "bold"), bg=BG_COLOR, fg=FG_COLOR).pack(anchor="nw")
        tk.Label(right, text=ROLL_LINE, font=("Segoe UI", 10), bg=BG_COLOR, fg=FG_COLOR).pack(anchor="nw", pady=(2,6))
        info = "SecureBox v2.2 — AES-GCM streaming encryption + SHA-256 hashing.\nKeep your password safe: it is not recoverable."
        tk.Label(right, text=info, wraplength=320, justify="left", bg=BG_COLOR, fg=FG_COLOR).pack(anchor="nw")

    def _open_output_folder(self):
        # open last output folder if exists, else open home
        path = getattr(self, "_last_output_dir", os.path.expanduser("~"))
        try:
            if os.name == "nt":
                os.startfile(path)
            elif os.name == "posix":
                # linux / mac
                if "darwin" in os.sys.platform:
                    os.system(f'open "{path}"')
                else:
                    os.system(f'xdg-open "{path}"')
            else:
                messagebox.showinfo("Open folder", f"Folder: {path}")
        except Exception as e:
            messagebox.showwarning("Open folder", f"Could not open folder: {e}")

    # -----------------------------
    # Drag & Drop (optional)
    # -----------------------------
    def _setup_dragdrop(self):
        if HAS_TKDN:
            try:
                # If the app was created with TkinterDnD.Tk() this will work best.
                self.root.drop_target_register(DND_FILES)
                self.root.dnd_bind('<<Drop>>', self._on_drop)
                self.log("Drag & Drop enabled.")
            except Exception:
                self.log("Drag & Drop not available in this environment.")
        else:
            self.log("Drag & Drop optional (install tkinterdnd2).")

    def _on_drop(self, event):
        data = event.data
        if data.startswith("{") and data.endswith("}"):
            data = data[1:-1]
        parts = data.split()
        if parts:
            path = parts[0]
            if os.path.isfile(path):
                self.selected_file_path.set(path)
                self._update_file_info(path)
                self.file_hash_text.set("")
                self.entered_hash_text.set("")
                self.log(f"Dropped: {os.path.basename(path)}")
            else:
                self.log("Dropped item is not a file.")

    # -----------------------------
    # Threaded ops: encrypt/decrypt/hash/verify
    # -----------------------------
    
    # --- [GUI TABDEELI 4] ---
    def _start_encrypt(self):
        path = self.selected_file_path.get().strip()
        pwd = self.user_password.get().strip()
        keyfile_path = self.selected_keyfile_path.get().strip()
        
        if not path or not pwd:
            messagebox.showwarning("Input required", "Please select a file and enter a password.")
            return

        keyfile_bytes = None
        if keyfile_path:
            try:
                with open(keyfile_path, "rb") as f:
                    keyfile_bytes = f.read()
                self.log("Keyfile loaded successfully.")
            except Exception as e:
                messagebox.showerror("Error", f"Could not read keyfile: {e}")
                return

        base, ext = os.path.splitext(path)
        out_path = path + ".sbox"
        i = 1
        candidate = out_path
        while os.path.exists(candidate):
            candidate = f"{base}_enc{i}.sbox"
            i += 1
        self._set_busy(True)
        self.log(f"Encrypting {os.path.basename(path)} → {os.path.basename(candidate)}")
        self._last_output_dir = os.path.dirname(candidate)
        # Pass keyfile_bytes to the worker
        threading.Thread(target=self._encrypt_worker, args=(path, candidate, pwd, keyfile_bytes), daemon=True).start()

    # --- [GUI TABDEELI 5] ---
    def _encrypt_worker(self, in_path, out_path, pwd, keyfile_bytes):
        try:
            def cb(processed, total):
                pct = (processed / total) * 100 if total else 0
                self.q.put(("op_progress", pct, f"Encrypting... {int(pct)}%"))
            # Pass keyfile_bytes to the stream
            encrypt_stream(in_path, out_path, pwd, progress_callback=cb, keyfile_bytes=keyfile_bytes)
            self.q.put(("op_done", f"Encrypted → {os.path.basename(out_path)}"))
        except Exception as e:
            self.q.put(("error", f"Encryption error: {e}"))

    # --- [GUI TABDEELI 6] ---
    def _start_decrypt(self):
        path = self.selected_file_path.get().strip()
        pwd = self.user_password.get().strip()
        keyfile_path = self.selected_keyfile_path.get().strip()
        
        if not path or not pwd:
            messagebox.showwarning("Input required", "Please select a file and enter the password.")
            return

        keyfile_bytes = None
        if keyfile_path:
            try:
                with open(keyfile_path, "rb") as f:
                    keyfile_bytes = f.read()
                self.log("Keyfile loaded successfully.")
            except Exception as e:
                messagebox.showerror("Error", f"Could not read keyfile: {e}")
                return
                
        if path.endswith(".sbox"):
            out_path = path[:-5]
        else:
            out_path = path + ".dec"
        base, ext = os.path.splitext(out_path)
        i = 1
        candidate = out_path
        while os.path.exists(candidate):
            candidate = f"{base}_dec{i}{ext}"
            i += 1
        self._set_busy(True)
        self.log(f"Decrypting {os.path.basename(path)} → {os.path.basename(candidate)}")
        self._last_output_dir = os.path.dirname(candidate)
        # Pass keyfile_bytes to the worker
        threading.Thread(target=self._decrypt_worker, args=(path, candidate, pwd, keyfile_bytes), daemon=True).start()

    # --- [GUI TABDEELI 7] ---
    def _decrypt_worker(self, in_path, out_path, pwd, keyfile_bytes):
        try:
            def cb(processed, total):
                pct = (processed / total) * 100 if total else 0
                self.q.put(("op_progress", pct, f"Decrypting... {int(pct)}%"))
            # Pass keyfile_bytes to the stream
            decrypt_stream(in_path, out_path, pwd, progress_callback=cb, keyfile_bytes=keyfile_bytes)
            self.q.put(("op_done", f"Decrypted → {os.path.basename(out_path)}"))
        except InvalidTag:
            self.q.put(("error", "Decryption failed — wrong password, wrong keyfile, or corrupted file."))
        except Exception as e:
            self.q.put(("error", f"Decryption error: {e}"))

    def _start_hash(self):
        path = self.selected_file_path.get().strip()
        if not path:
            messagebox.showwarning("Input required", "Please select a file to hash.")
            return
        self._set_busy(True)
        self.log(f"Calculating hash for {os.path.basename(path)}")
        threading.Thread(target=self._hash_worker, args=(path,), daemon=True).start()

    def _hash_worker(self, path):
        try:
            def cb(processed, total):
                pct = (processed / total) * 100 if total else 0
                self.q.put(("hash_progress", pct))
            h = calculate_hash_file(path, progress_callback=cb)
            self.q.put(("hash_done", h))
        except Exception as e:
            self.q.put(("error", f"Hashing error: {e}"))

    def _verify_hash(self):
        path = self.selected_file_path.get().strip()
        expected = self.entered_hash_text.get().strip().lower()
        if not path or not expected:
            messagebox.showwarning("Input required", "Please select a file and enter expected hash.")
            return
        self._set_busy(True)
        self.hash_progress['value'] = 0
        self.log("Verifying hash...")
        threading.Thread(target=self._verify_worker, args=(path, expected), daemon=True).start()

    def _verify_worker(self, path, expected):
        try:
            def cb(processed, total):
                pct = (processed / total) * 100 if total else 0
                self.q.put(("hash_progress", pct))
            h = calculate_hash_file(path, progress_callback=cb)
            ok = (h.lower() == expected.lower())
            self.q.put(("verify_done", h, ok))
        except Exception as e:
            self.q.put(("error", f"Verification error: {e}"))

    # -----------------------------
    # Queue processing
    # -----------------------------
    def _process_queue(self):
        try:
            item = self.q.get_nowait()
        except queue.Empty:
            item = None

        while item:
            tag = item[0]
            if tag == "op_progress":
                pct, label = item[1], item[2]
                self.op_progress['value'] = pct
                self.progress_label.config(text=label)
            elif tag == "op_done":
                msg = item[1]
                self.log(msg)
                self.op_progress['value'] = 100
                self.progress_label.config(text="Operation complete.")
                messagebox.showinfo("Result", msg)
                self.user_password.set("")
                self.selected_keyfile_path.set("") # <<< [GUI TABDEELI 8]
                self._set_busy(False)
            elif tag == "hash_progress":
                pct = item[1]
                self.hash_progress['value'] = pct
            elif tag == "hash_done":
                h = item[1]
                self.file_hash_text.set(h)
                self.hash_progress['value'] = 100
                self.log("Hash calculation complete.")
                messagebox.showinfo("Hash", f"SHA-256:\n{h}")
                self._set_busy(False)
            elif tag == "verify_done":
                h, ok = item[1], item[2]
                self.file_hash_text.set(h)
                self.hash_progress['value'] = 100
                if ok:
                    self.verify_status_lbl.config(text="Verification SUCCESS — hashes match ✅", fg=SECOND_ACCENT)
                    self.log("Verification SUCCESS: hashes match.")
                    messagebox.showinfo("Verify", "Hashes match ✅ File is NOT tampered.")
                else:
                    self.verify_status_lbl.config(text="Verification FAILED — hashes differ ❌", fg=ERROR_ACCENT)
                    self.log("Verification FAILED: hashes differ.")
                    messagebox.showwarning("Verify", "Hashes DO NOT match ❌ File may be tampered.")
                self._set_busy(False)
            elif tag == "error":
                self.log("Error: " + item[1])
                messagebox.showerror("Error", item[1])
                self.selected_keyfile_path.set("") # <<< [GUI TABDEELI 9]
                self._set_busy(False)

            try:
                item = self.q.get_nowait()
            except queue.Empty:
                item = None

        self.root.after(120, self._process_queue)

    # --- [GUI TABDEELI 10 & 11] ---
    def _set_busy(self, busy: bool):
        if busy:
            self.btn_encrypt.disable(); self.btn_decrypt.disable(); self.btn_hash.disable(); self.btn_verify.disable()
            try:
                self.file_entry.config(state="readonly")
                self.pwd_entry.config(state="disabled")
                self.expected_hash_entry.config(state="disabled")
                self.keyfile_entry.config(state="readonly") # <<< [GUI TABDEELI 10]
            except Exception:
                pass
        else:
            self.btn_encrypt.enable(); self.btn_decrypt.enable(); self.btn_hash.enable(); self.btn_verify.enable()
            try:
                self.file_entry.config(state="normal")
                self.pwd_entry.config(state="normal")
                self.expected_hash_entry.config(state="normal")
                self.keyfile_entry.config(state="normal") # <<< [GUI TABDEELI 11]
            except Exception:
                pass
            self.op_progress['value'] = 0
            self.hash_progress['value'] = 0
            self.progress_label.config(text="Idle")
            self.verify_status_lbl.config(text="")

# -----------------------------
# Entrypoint
# -----------------------------
def main():
    # If user has tkinterdnd2 and wants drag-drop, best to create root via TkinterDnD.Tk()
    if HAS_TKDN:
        try:
            root = TkinterDnD.Tk()
        except Exception:
            root = tk.Tk()
    else:
        root = tk.Tk()

    app = SecureBoxApp(root)
    root.mainloop()

if __name__ == "__main__":
    main()