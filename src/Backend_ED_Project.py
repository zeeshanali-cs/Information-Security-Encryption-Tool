# -----------------------------
# Crypto helpers
# -----------------------------
def derive_key(password: str, salt: bytes) -> bytes:
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=ITERATIONS,
        backend=default_backend()
    )
    return kdf.derive(password.encode("utf-8"))

def encrypt_stream(in_path: str, out_path: str, password: str, progress_callback=None):
    salt = os.urandom(SALT_SIZE)
    key = derive_key(password, salt)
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

def decrypt_stream(in_path: str, out_path: str, password: str, progress_callback=None):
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

        key = derive_key(password, salt)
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
