import base64
import hashlib
import json
import mimetypes
import os
import time
from Crypto.Cipher import AES, PKCS1_v1_5
from Crypto.PublicKey import RSA
from Crypto.Util.Padding import pad, unpad
from flask import Flask, redirect, render_template, request, send_from_directory, session, url_for
from werkzeug.utils import secure_filename

app = Flask(__name__)
app.secret_key = 'kunci_rahasia_hr_vault_sangat_aman'
app.config['UPLOAD_FOLDER'] = 'uploads'
os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)

USERS_FILE = 'users_store.json'
FILES_META_FILE = 'files_meta.json'
LOGS_FILE = 'benchmark_logs.json'
REQUESTS_FILE = 'shared_requests.json'

DIRECT_TOKEN_KEY = hashlib.sha256(app.secret_key.encode('utf-8')).digest()[:16]
user_previews = {}


def encode_direct_code(enc_filename: str, aes_key: bytes) -> str:
    raw_obj = json.dumps({
        'f': enc_filename,
        'k': aes_key.hex(),
    }).encode('utf-8')
    cipher = AES.new(DIRECT_TOKEN_KEY, AES.MODE_CBC)
    ct = cipher.encrypt(pad(raw_obj, AES.block_size))
    return 'DIR:' + base64.urlsafe_b64encode(cipher.iv + ct).decode('utf-8')


def decode_direct_code(code_str: str):
    token = code_str.replace('\n', '').replace('\r', '').strip()
    if token.startswith('DIR:'):
        token = token[4:].strip()
    blob = base64.urlsafe_b64decode(token.encode('utf-8'))
    iv = blob[:16]
    ct = blob[16:]
    cipher = AES.new(DIRECT_TOKEN_KEY, AES.MODE_CBC, iv=iv)
    raw_obj = json.loads(unpad(cipher.decrypt(ct), AES.block_size).decode('utf-8'))
    return raw_obj['f'], bytes.fromhex(raw_obj['k'])


def load_json_list(filepath):
    if os.path.exists(filepath):
        try:
            with open(filepath, 'r', encoding='utf-8') as f:
                data = json.load(f)
                if isinstance(data, list):
                    return data
        except Exception:
            pass
    return []


def save_json_list(filepath, data):
    with open(filepath, 'w', encoding='utf-8') as f:
        json.dump(data, f, indent=2)


benchmark_logs = load_json_list(LOGS_FILE)
shared_requests = load_json_list(REQUESTS_FILE)


def generate_user_entry(password, label=''):
    key = RSA.generate(2048)
    return {
        'pass': password,
        'label': label.strip() or 'pengguna',
        'rsa_private': key.export_key().decode('utf-8'),
        'rsa_public': key.publickey().export_key().decode('utf-8'),
    }


def save_users(users_dict):
    serializable = {}
    for uname, data in users_dict.items():
        rsa_key_obj = data.get('rsa_key')
        rsa_pub_obj = data.get('rsa_public')

        priv = (
            rsa_key_obj.export_key().decode('utf-8')
            if hasattr(rsa_key_obj, 'export_key')
            else data.get('rsa_private', '')
        )
        pub = (
            rsa_pub_obj.export_key().decode('utf-8')
            if hasattr(rsa_pub_obj, 'export_key')
            else data.get('rsa_public', '')
        )
        serializable[uname] = {
            'pass': data['pass'],
            'label': data.get('label', 'pengguna'),
            'rsa_private': priv,
            'rsa_public': pub,
        }
    with open(USERS_FILE, 'w', encoding='utf-8') as f:
        json.dump(serializable, f, indent=2)


def load_users():
    if not os.path.exists(USERS_FILE):
        default_users = {
            'hrd': generate_user_entry('rahasia123', 'staf hrd'),
            'manager': generate_user_entry('manager123', 'manager divisi'),
            'karyawan': generate_user_entry('karyawan123', 'karyawan umum'),
        }
        save_users(default_users)

    with open(USERS_FILE, 'r', encoding='utf-8') as f:
        raw = json.load(f)

    parsed = {}
    for uname, data in raw.items():
        parsed[uname] = {
            'pass': data['pass'],
            'label': data.get('label', 'pengguna'),
            'rsa_key': RSA.import_key(data['rsa_private']),
            'rsa_public': RSA.import_key(data['rsa_public']),
        }
    return parsed


def load_files_meta():
    if os.path.exists(FILES_META_FILE):
        try:
            with open(FILES_META_FILE, 'r', encoding='utf-8') as f:
                data = json.load(f)
                if isinstance(data, dict):
                    return data
        except Exception:
            pass
    return {}


def save_files_meta(meta_dict):
    with open(FILES_META_FILE, 'w', encoding='utf-8') as f:
        json.dump(meta_dict, f, indent=2)


users_db = load_users()
files_meta = load_files_meta()


def extract_aes_key_and_payload(enc_filepath: str):
    with open(enc_filepath, 'rb') as f:
        content = f.read()
    if b':::' in content:
        parts = content.split(b':::', 1)
        return parts[0][:16], parts[1]
    return b'Sixteen byte key', content


def clean_orig_filename(enc_filename: str) -> str:
    orig_filename = enc_filename.replace('.aes.enc', '')
    if '__' in orig_filename:
        orig_filename = orig_filename.split('__', 1)[1]
    return orig_filename


def build_raw_bytes_preview(raw_bytes: bytes, display_name: str, mode_label: str, enc_filename: str = ''):
    guessed_mime, _ = mimetypes.guess_type(display_name)
    mime = guessed_mime or ('text/plain' if display_name.lower().endswith('.txt') else 'application/octet-stream')

    text_content = None
    data_url = None

    if mime.startswith('image/'):
        if len(raw_bytes) <= 2_500_000:
            b64_img = base64.b64encode(raw_bytes).decode('utf-8')
            data_url = f'data:{mime};base64,{b64_img}'
    else:
        for enc_try in ('utf-8', 'latin-1'):
            try:
                decoded_txt = raw_bytes.decode(enc_try)
                if '\x00' not in decoded_txt:
                    text_content = decoded_txt[:20000]
                    if len(decoded_txt) > 20000:
                        text_content += '\n\n... [dipotong karena terlalu panjang]'
                    break
            except Exception:
                continue

    hex_sample = raw_bytes[:512].hex(' ')
    if len(raw_bytes) > 512:
        hex_sample += ' ...'

    return {
        'title': mode_label,
        'filename': display_name,
        'enc_filename': enc_filename,
        'mime': mime,
        'size': len(raw_bytes),
        'text_content': text_content,
        'data_url': data_url,
        'hex_preview': hex_sample,
    }


def build_encrypted_preview(enc_filename: str):
    filepath = os.path.join(app.config['UPLOAD_FOLDER'], enc_filename)
    with open(filepath, 'rb') as f:
        raw_enc = f.read()

    b64_text = base64.b64encode(raw_enc[:4000]).decode('utf-8')
    if len(raw_enc) > 4000:
        b64_text += '... [truncated]'

    return {
        'title': 'Isi File Terenkripsi (Ciphertext / .enc)',
        'filename': enc_filename,
        'enc_filename': enc_filename,
        'mime': 'application/octet-stream',
        'size': len(raw_enc),
        'text_content': b64_text,
        'data_url': None,
        'hex_preview': raw_enc[:512].hex(' ') + (' ...' if len(raw_enc) > 512 else ''),
    }


def decrypt_to_bytes(enc_filename: str, aes_key: bytes) -> bytes:
    filepath = os.path.join(app.config['UPLOAD_FOLDER'], enc_filename)
    if not os.path.exists(filepath):
        raise FileNotFoundError(f'File terenkripsi "{enc_filename}" tidak ditemukan di server.')

    if len(aes_key) not in (16, 24, 32):
        raise ValueError(f'Panjang kunci AES tidak valid ({len(aes_key)} bytes). Pastikan kunci RSA sesuai dengan akun kamu.')

    _, encrypted_payload = extract_aes_key_and_payload(filepath)
    if len(encrypted_payload) < 32:
        raise ValueError('Payload terenkripsi terlalu pendek atau rusak.')

    iv = encrypted_payload[:16]
    ciphertext = encrypted_payload[16:]

    cipher_aes = AES.new(aes_key, AES.MODE_CBC, iv=iv)
    return unpad(cipher_aes.decrypt(ciphertext), AES.block_size)


def send_decrypted_file(enc_filename: str, aes_key: bytes):
    decrypted_data = decrypt_to_bytes(enc_filename, aes_key)
    orig_filename = clean_orig_filename(enc_filename)
    out_name = 'decrypted_' + orig_filename
    decrypted_filepath = os.path.join(app.config['UPLOAD_FOLDER'], out_name)
    with open(decrypted_filepath, 'wb') as f:
        f.write(decrypted_data)

    return send_from_directory(app.config['UPLOAD_FOLDER'], out_name, as_attachment=True)


def build_user_access_summary(current_user: str, other_users: list):
    """
    Untuk setiap user lain (kecuali current_user):
    - approved_files: list file yg sudah di-acc dari target_u ke current_user
    - pending_count: jumlah req ke target_u yg masih berstatus Pending
    - has_any_req: True jika current_user pernah req ke target_u
    """
    summary = {}
    for target_u in other_users:
        approved_files = []
        pending_count = 0
        has_any_req = False

        for req in shared_requests:
            if req.get('requester') == current_user and req.get('target') == target_u:
                has_any_req = True
                status = req.get('status')
                if status == 'Pending':
                    pending_count += 1
                elif status == 'Approved':
                    # dukung format baru (list granted_files) maupun lama (single filename)
                    granted = req.get('granted_files')
                    if isinstance(granted, list):
                        for item in granted:
                            fname = item.get('filename')
                            if fname and fname not in approved_files:
                                approved_files.append(fname)
                    elif req.get('filename'):
                        fname = req.get('filename')
                        if fname not in approved_files:
                            approved_files.append(fname)

        summary[target_u] = {
            'approved_files': approved_files,
            'pending_count': pending_count,
            'has_any_req': has_any_req,
        }
    return summary


@app.route('/login', methods=['GET', 'POST'])
def login():
    error_msg = None
    if request.method == 'POST':
        username = (request.form.get('username') or '').strip().lower()
        password = request.form.get('password') or ''
        if username in users_db and users_db[username]['pass'] == password:
            session['user'] = username
            return redirect(url_for('index'))
        error_msg = 'Username atau password salah! Cek kembali kredensial Anda.'
    return render_template('login.html', error=error_msg, reg_error=None)


@app.route('/register', methods=['POST'])
def register():
    username = (request.form.get('new_username') or '').strip().lower()
    password = request.form.get('new_password') or ''
    label = (request.form.get('user_label') or '').strip()

    if not username or not password:
        return render_template(
            'login.html',
            error=None,
            reg_error='Username, keterangan username, dan password wajib diisi.',
        )
    if username in users_db:
        return render_template(
            'login.html',
            error=None,
            reg_error='Username tersebut sudah terdaftar, gunakan nama lain.',
        )

    users_db[username] = generate_user_entry(password, label)
    save_users(users_db)
    session['user'] = username
    return redirect(url_for('index'))


@app.route('/logout')
def logout():
    session.pop('user', None)
    return redirect(url_for('login'))


@app.route('/')
def index():
    if 'user' not in session:
        return redirect(url_for('login'))

    current_user = session['user']
    all_files = os.listdir(app.config['UPLOAD_FOLDER'])
    enc_files = [f for f in all_files if f.endswith('.enc')]

    my_files = [f for f in enc_files if files_meta.get(f) == current_user]
    other_users = [u for u in users_db.keys() if u != current_user]

    requested_enc_files = set()
    for req in shared_requests:
        if req.get('requester') == current_user:
            if req.get('filename'):
                requested_enc_files.add(req.get('filename'))
            if isinstance(req.get('granted_files'), list):
                for gf in req.get('granted_files'):
                    if gf.get('filename'):
                        requested_enc_files.add(gf.get('filename'))

    visible_logs = []
    for log in benchmark_logs:
        enc_name = log.get('enc_filename')
        is_own = log.get('owner') == current_user
        is_requested = enc_name in requested_enc_files
        if is_own or is_requested:
            log_copy = dict(log)
            log_copy['relation'] = 'Upload Sendiri' if is_own else 'Request Akses'
            if is_own and enc_name and os.path.exists(os.path.join(app.config['UPLOAD_FOLDER'], enc_name)):
                aes_k, _ = extract_aes_key_and_payload(os.path.join(app.config['UPLOAD_FOLDER'], enc_name))
                log_copy['direct_code'] = encode_direct_code(enc_name, aes_k)
            else:
                log_copy['direct_code'] = None
            visible_logs.append(log_copy)

    user_access_summary = build_user_access_summary(current_user, other_users)

    return render_template(
        'dashboard.html',
        files=enc_files,
        my_files=my_files,
        files_meta=files_meta,
        logs=visible_logs,
        current_user=current_user,
        other_users=other_users,
        users_db=users_db,
        shared_requests=shared_requests,
        user_access_summary=user_access_summary,
        preview=user_previews.get(current_user),
    )


@app.route('/upload', methods=['POST'])
def upload_file():
    if 'user' not in session:
        return redirect(url_for('login'))

    uploaded_file = request.files.get('file')
    if not uploaded_file or uploaded_file.filename == '':
        return redirect(url_for('index'))

    current_user = session['user']
    filename = secure_filename(uploaded_file.filename)
    filepath = os.path.join(app.config['UPLOAD_FOLDER'], filename)
    uploaded_file.save(filepath)

    file_size = os.path.getsize(filepath)
    with open(filepath, 'rb') as f:
        plaintext = f.read()

    aes_key = os.urandom(16)

    start_time = time.time()
    cipher = AES.new(aes_key, AES.MODE_CBC)
    ciphertext = cipher.encrypt(pad(plaintext, AES.block_size))
    encrypted_payload = cipher.iv + ciphertext
    elapsed_time = time.time() - start_time

    encrypted_filename = f'{current_user}__{filename}.aes.enc'
    encrypted_filepath = os.path.join(app.config['UPLOAD_FOLDER'], encrypted_filename)
    with open(encrypted_filepath, 'wb') as f:
        f.write(aes_key + b':::' + encrypted_payload)

    files_meta[encrypted_filename] = current_user
    save_files_meta(files_meta)

    benchmark_logs.append({
        'filename': filename,
        'enc_filename': encrypted_filename,
        'owner': current_user,
        'size': file_size,
        'cipher': 'AES-CBC',
        'time': round(elapsed_time, 6),
    })
    save_json_list(LOGS_FILE, benchmark_logs)

    user_previews[current_user] = build_raw_bytes_preview(
        plaintext, filename, 'Plaintext File Upload', encrypted_filename
    )

    os.remove(filepath)
    return redirect(url_for('index'))


@app.route('/view_own/<enc_filename>', methods=['POST'])
def view_own(enc_filename):
    if 'user' not in session:
        return redirect(url_for('login'))

    current_user = session['user']
    safe_name = os.path.basename(enc_filename)
    mode = request.form.get('mode', 'plain')

    if files_meta.get(safe_name) != current_user:
        return 'Akses ditolak! File ini bukan hasil upload kamu.', 403

    filepath = os.path.join(app.config['UPLOAD_FOLDER'], safe_name)
    if not os.path.exists(filepath):
        return 'File tidak ditemukan.', 404

    try:
        if mode == 'enc':
            user_previews[current_user] = build_encrypted_preview(safe_name)
        else:
            aes_key, _ = extract_aes_key_and_payload(filepath)
            dec_bytes = decrypt_to_bytes(safe_name, aes_key)
            orig_name = clean_orig_filename(safe_name)
            user_previews[current_user] = build_raw_bytes_preview(
                dec_bytes, orig_name, 'Hasil Dekripsi (Plaintext)', safe_name
            )
        return redirect(url_for('index'))
    except Exception as err:
        return f'Gagal menampilkan preview file: {str(err)}'


@app.route('/decrypt_own/<enc_filename>', methods=['POST'])
def decrypt_own(enc_filename):
    if 'user' not in session:
        return redirect(url_for('login'))

    current_user = session['user']
    safe_name = os.path.basename(enc_filename)
    if files_meta.get(safe_name) != current_user:
        return 'Akses ditolak! File ini bukan hasil upload kamu.', 403

    filepath = os.path.join(app.config['UPLOAD_FOLDER'], safe_name)
    if not os.path.exists(filepath):
        return 'File tidak ditemukan.', 404

    try:
        aes_key, _ = extract_aes_key_and_payload(filepath)
        return send_decrypted_file(safe_name, aes_key)
    except Exception as err:
        return f'Gagal mendekripsi file: {str(err)}'


@app.route('/request_data', methods=['POST'])
def request_data():
    if 'user' not in session:
        return redirect(url_for('login'))

    target_user = request.form.get('target_user')
    note = (request.form.get('request_note') or '').strip()
    requester = session['user']

    if target_user not in users_db or target_user == requester:
        return redirect(url_for('index'))

    shared_requests.append({
        'id': len(shared_requests),
        'requester': requester,
        'target': target_user,
        'note': note,
        'status': 'Pending',
        'granted_files': [],
    })
    save_json_list(REQUESTS_FILE, shared_requests)
    return redirect(url_for('index'))


@app.route('/share_key/<target_requester>/<int:req_id>', methods=['POST'])
def share_key(target_requester, req_id):
    if 'user' not in session:
        return redirect(url_for('login'))

    current_user = session['user']

    if req_id < 0 or req_id >= len(shared_requests):
        return 'Request tidak ditemukan!', 404

    req_item = shared_requests[req_id]

    if req_item['target'] != current_user or req_item['requester'] != target_requester:
        return 'Akses ditolak! Hanya target yang diminta yang bisa menyetujui request ini.', 403

    if target_requester not in users_db:
        return 'Akun peminta tidak ditemukan!'

    selected_files = request.form.getlist('files_to_share')
    if not selected_files:
        single_file = request.form.get('file_to_share')
        if single_file:
            selected_files = [single_file]

    if not selected_files:
        return 'Pilih minimal satu file milikmu yang ingin dibagikan!'

    requester_public_key = users_db[target_requester]['rsa_public']
    granted_list = []

    for filename in selected_files:
        filepath = os.path.join(app.config['UPLOAD_FOLDER'], filename)
        if not os.path.exists(filepath):
            return f'File "{filename}" tidak ditemukan di server!'
        if files_meta.get(filename) != current_user:
            return f'Akses ditolak! File "{filename}" bukan milikmu.', 403

        aes_key, _ = extract_aes_key_and_payload(filepath)
        try:
            cipher_rsa = PKCS1_v1_5.new(requester_public_key)
            encrypted_aes_key = cipher_rsa.encrypt(aes_key)
        except Exception as e:
            return f'Gagal mengenkripsi kunci dengan RSA untuk "{filename}": {str(e)}'

        encrypted_aes_key_b64 = base64.b64encode(encrypted_aes_key).decode('utf-8')
        granted_list.append({
            'filename': filename,
            'encrypted_key': encrypted_aes_key_b64,
        })

    shared_requests[req_id]['status'] = 'Approved'
    shared_requests[req_id]['granted_files'] = granted_list
    # simpan juga kompatibilitas field pertama
    shared_requests[req_id]['filename'] = granted_list[0]['filename']
    shared_requests[req_id]['encrypted_key'] = granted_list[0]['encrypted_key']
    save_json_list(REQUESTS_FILE, shared_requests)

    return redirect(url_for('index'))


@app.route('/decrypt_shared', methods=['POST'])
def decrypt_shared():
    if 'user' not in session:
        return redirect(url_for('login'))

    current_user = session['user']
    code_input = (request.form.get('encrypted_key') or '').replace('\n', '').replace('\r', '').strip()
    filename = (request.form.get('filename') or '').strip()
    action = request.form.get('action', 'download')

    try:
        if code_input.startswith('DIR:'):
            target_enc_file, aes_key = decode_direct_code(code_input)
            safe_enc_file = os.path.basename(target_enc_file)
        else:
            if not filename:
                return 'Pilih berkas yang sudah disetujui dulu jika memakai kode kunci RSA dari request.'
            safe_enc_file = os.path.basename(filename)

            # pastikan file memang pernah di-approve ke current_user
            is_approved_for_me = False
            for req in shared_requests:
                if req.get('requester') == current_user and req.get('status') == 'Approved':
                    if req.get('filename') == safe_enc_file:
                        is_approved_for_me = True
                        break
                    for gf in req.get('granted_files') or []:
                        if gf.get('filename') == safe_enc_file:
                            is_approved_for_me = True
                            break
                if is_approved_for_me:
                    break

            if not is_approved_for_me:
                return 'Akses ditolak! Berkas ini belum disetujui (di-acc) untuk akun kamu.', 403

            encrypted_aes_key = base64.b64decode(code_input)
            private_key = users_db[current_user]['rsa_key']
            cipher_rsa = PKCS1_v1_5.new(private_key)

            sentinel = os.urandom(16)
            decrypted_key = cipher_rsa.decrypt(encrypted_aes_key, sentinel)
            if not decrypted_key or decrypted_key == sentinel or len(decrypted_key) not in (16, 24, 32):
                raise ValueError('Kunci RSA tidak cocok untuk mendekripsi file ini dengan akun kamu.')
            aes_key = decrypted_key

        if action == 'view':
            dec_bytes = decrypt_to_bytes(safe_enc_file, aes_key)
            orig_name = clean_orig_filename(safe_enc_file)
            user_previews[current_user] = build_raw_bytes_preview(
                dec_bytes, orig_name, 'Hasil Dekripsi Bersama', safe_enc_file
            )
            return redirect(url_for('index'))

        return send_decrypted_file(safe_enc_file, aes_key)
    except Exception as err:
        return f'Gagal mendekripsi file "{filename or "otomatis"}"! Pastikan file dan kunci RSA sesuai. (Detail: {str(err)})'


if __name__ == '__main__':
    app.run(debug=True)