import base64
from datetime import datetime, timezone
import hashlib
import io
import json
import mimetypes
import os
import time
from Crypto.Cipher import AES, PKCS1_v1_5
from Crypto.Hash import SHA256
from Crypto.PublicKey import RSA
from Crypto.Signature import pkcs1_15
from Crypto.Util.Padding import pad, unpad
from flask import Flask, Response, redirect, render_template, request, send_from_directory, session, url_for
from pypdf import PdfReader, PdfWriter
from werkzeug.utils import secure_filename

app = Flask(__name__)
app.secret_key = 'kunci_rahasia_hr_vault_sangat_aman'
app.config['UPLOAD_FOLDER'] = 'uploads'
os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)
USERS_FILE, FILES_META_FILE, LOGS_FILE, REQUESTS_FILE = 'users_store.json', 'files_meta.json', 'benchmark_logs.json', 'shared_requests.json'
DIRECT_TOKEN_KEY = hashlib.sha256(app.secret_key.encode('utf-8')).digest()[:16]
user_previews, user_sig_results, user_key_notices = {}, {}, {}
SIG_FIELDS = ('/HRVaultSigner', '/HRVaultSignerLabel', '/HRVaultDocHash', '/HRVaultSignature', '/HRVaultSignedAt')

def encode_direct_code(enc_filename: str, aes_key: bytes) -> str:
    c = AES.new(DIRECT_TOKEN_KEY, AES.MODE_CBC)
    return 'DIR:' + base64.urlsafe_b64encode(c.iv + c.encrypt(pad(json.dumps({'f': enc_filename, 'k': aes_key.hex()}).encode('utf-8'), AES.block_size))).decode('utf-8')

def decode_direct_code(code_str: str):
    tok = code_str.replace('\n', '').replace('\r', '').strip()
    if tok.startswith('DIR:'): tok = tok[4:].strip()
    blob = base64.urlsafe_b64decode(tok.encode('utf-8'))
    obj = json.loads(unpad(AES.new(DIRECT_TOKEN_KEY, AES.MODE_CBC, iv=blob[:16]).decrypt(blob[16:]), AES.block_size).decode('utf-8'))
    return obj['f'], bytes.fromhex(obj['k'])

def load_json_list(fp):
    if os.path.exists(fp):
        try:
            with open(fp, 'r', encoding='utf-8') as f: d = json.load(f)
            if isinstance(d, list): return d
        except Exception: pass
    return []

def save_json_list(fp, d):
    with open(fp, 'w', encoding='utf-8') as f: json.dump(d, f, indent=2)

benchmark_logs, shared_requests = load_json_list(LOGS_FILE), load_json_list(REQUESTS_FILE)

def generate_user_entry(password, label=''):
    k = RSA.generate(2048)
    return {'pass': password, 'label': label.strip() or 'pengguna', 'rsa_private': k.export_key().decode('utf-8'), 'rsa_public': k.publickey().export_key().decode('utf-8')}

def save_users(users_dict):
    ser = {u: {'pass': d['pass'], 'label': d.get('label', 'pengguna'), 'rsa_private': d['rsa_key'].export_key().decode('utf-8') if hasattr(d.get('rsa_key'), 'export_key') else d.get('rsa_private', ''), 'rsa_public': d['rsa_public'].export_key().decode('utf-8') if hasattr(d.get('rsa_public'), 'export_key') else d.get('rsa_public', '')} for u, d in users_dict.items()}
    with open(USERS_FILE, 'w', encoding='utf-8') as f: json.dump(ser, f, indent=2)

def ensure_keys(entry: dict, force_regen: bool = False) -> tuple[dict, bool]:
    priv, pub = (entry.get('rsa_private') or '').strip(), (entry.get('rsa_public') or '').strip()
    if not force_regen and priv and pub:
        try:
            po, puo = RSA.import_key(priv), RSA.import_key(pub)
            if po.has_private() and po.publickey().export_key() == puo.export_key(): return entry, False
        except Exception: pass
    k = RSA.generate(2048)
    entry['rsa_private'], entry['rsa_public'] = k.export_key().decode('utf-8'), k.publickey().export_key().decode('utf-8')
    return entry, True

def load_users():
    changed = False
    if not os.path.exists(USERS_FILE): save_users({'hrd': generate_user_entry('rahasia123', 'staf hrd'), 'manager': generate_user_entry('manager123', 'manager divisi'), 'karyawan': generate_user_entry('karyawan123', 'karyawan umum')})
    with open(USERS_FILE, 'r', encoding='utf-8') as f: raw = json.load(f)
    parsed = {}
    for u, d in raw.items():
        d, ch = ensure_keys(d)
        if ch: changed = True
        parsed[u] = {'pass': d['pass'], 'label': d.get('label', 'pengguna'), 'rsa_key': RSA.import_key(d['rsa_private']), 'rsa_public': RSA.import_key(d['rsa_public'])}
    if changed: save_users(parsed)
    return parsed

def get_user_pem_pair(u: str) -> tuple[str, str]:
    d = users_db[u]
    priv = d['rsa_key'].export_key().decode('utf-8') if hasattr(d.get('rsa_key'), 'export_key') else (d.get('rsa_private') or '')
    pub = d['rsa_public'].export_key().decode('utf-8') if hasattr(d.get('rsa_public'), 'export_key') else (d.get('rsa_public') or '')
    return priv, pub

def load_files_meta():
    if os.path.exists(FILES_META_FILE):
        try:
            with open(FILES_META_FILE, 'r', encoding='utf-8') as f: d = json.load(f)
            if isinstance(d, dict): return d
        except Exception: pass
    return {}

def save_files_meta(m):
    with open(FILES_META_FILE, 'w', encoding='utf-8') as f: json.dump(m, f, indent=2)

users_db, files_meta = load_users(), load_files_meta()

def _canonical_pdf_bytes(pdf_bytes: bytes) -> bytes:
    r, w = PdfReader(io.BytesIO(pdf_bytes)), PdfWriter()
    for p in r.pages: w.add_page(p)
    dig = [f'{i}:{hashlib.sha256((p.extract_text() or "").encode("utf-8", errors="replace")).hexdigest()}' for i, p in enumerate(r.pages)]
    out = io.BytesIO()
    w.write(out)
    return out.getvalue() + b'||PAGES||' + '|'.join(dig).encode('utf-8')

def compute_pdf_hash_hex(pdf_bytes: bytes) -> str:
    return hashlib.sha256(_canonical_pdf_bytes(pdf_bytes)).hexdigest()

def sign_digest_with_private_key(doc_hash_hex: str, priv_key) -> str:
    return base64.b64encode(pkcs1_15.new(priv_key).sign(SHA256.new(bytes.fromhex(doc_hash_hex)))).decode('utf-8')

def embed_signature_in_pdf(pdf_bytes: bytes, signer: str, signer_label: str, priv_key) -> tuple[bytes, dict]:
    h_hex = compute_pdf_hash_hex(pdf_bytes)
    sig_b64, ts = sign_digest_with_private_key(h_hex, priv_key), datetime.now(timezone.utc).isoformat()
    r, w = PdfReader(io.BytesIO(pdf_bytes)), PdfWriter()
    for p in r.pages: w.add_page(p)
    meta = {k: str(v) for k, v in (r.metadata or {}).items() if k not in SIG_FIELDS and v is not None}
    meta.update({'/HRVaultSigner': signer, '/HRVaultSignerLabel': signer_label, '/HRVaultDocHash': h_hex, '/HRVaultSignature': sig_b64, '/HRVaultSignedAt': ts, '/Producer': f'HR Vault Digital Signature ({signer})'})
    w.add_metadata(meta)
    buf = io.BytesIO()
    w.write(buf)
    return buf.getvalue(), {'signer': signer, 'signer_label': signer_label, 'doc_hash': h_hex, 'signature_b64': sig_b64, 'signed_at': ts}

def verify_embedded_pdf_signature(pdf_bytes: bytes, udb: dict) -> dict:
    try: r = PdfReader(io.BytesIO(pdf_bytes))
    except Exception as e: return {'valid': False, 'status': 'BUKAN PDF VALID', 'message': f'gagal baca pdf: {e}'}
    m = r.metadata or {}
    signer, label, emb_h, sig_b64, ts = m.get('/HRVaultSigner'), m.get('/HRVaultSignerLabel') or '-', m.get('/HRVaultDocHash'), m.get('/HRVaultSignature'), m.get('/HRVaultSignedAt') or '-'
    if not signer or not sig_b64: return {'valid': False, 'status': 'TIDAK BERTANDA TANGAN', 'message': 'metadata tanda tangan hr vault gak ada di pdf ini.', 'signer': signer or '-', 'signer_label': label, 'signed_at': ts}
    uk = str(signer).strip().lower()
    if uk not in udb: return {'valid': False, 'status': 'PENANDATANGAN TIDAK DIKENAL', 'message': f'akun "{uk}" gak ketemu.', 'signer': uk, 'signer_label': label, 'signed_at': ts}
    cur_h = compute_pdf_hash_hex(pdf_bytes)
    h_ok = (emb_h == cur_h) if emb_h else True
    try:
        pkcs1_15.new(udb[uk]['rsa_public']).verify(SHA256.new(bytes.fromhex(cur_h)), base64.b64decode(str(sig_b64).strip()))
        rsa_ok = True
    except Exception: rsa_ok = False
    if rsa_ok and h_ok: return {'valid': True, 'status': 'VALID (TERVERIFIKASI)', 'message': f'tanda tangan valid dari "{uk}" dan isi pdf masi utuh.', 'signer': uk, 'signer_label': label, 'signed_at': ts, 'doc_hash': cur_h}
    return {'valid': False, 'status': 'TIDAK VALID / TERUBAH', 'message': 'verifikasi gagal! isi pdf kemungkinan dah berubah atau ttd gak cocok.', 'signer': uk, 'signer_label': label, 'signed_at': ts, 'doc_hash': cur_h}

def extract_aes_key_and_payload(enc_filepath: str):
    with open(enc_filepath, 'rb') as f: c = f.read()
    if b':::' in c:
        p = c.split(b':::', 1)
        return p[0][:16], p[1]
    return b'Sixteen byte key', c

def clean_orig_filename(enc_filename: str) -> str:
    n = enc_filename.replace('.aes.enc', '')
    return n.split('__', 1)[1] if '__' in n else n

def build_raw_bytes_preview(raw_bytes: bytes, display_name: str, mode_label: str, enc_filename: str = ''):
    mime = (mimetypes.guess_type(display_name)[0]) or ('text/plain' if display_name.lower().endswith('.txt') else 'application/octet-stream')
    txt = None
    durl = f'data:{mime};base64,{base64.b64encode(raw_bytes).decode("utf-8")}' if mime.startswith('image/') and len(raw_bytes) <= 2_500_000 else None
    if mime == 'application/pdf':
        si = verify_embedded_pdf_signature(raw_bytes, users_db)
        txt = f"[Info PDF & Digital Signature]\nStatus : {si.get('status')}\nSigner : {si.get('signer', '-')}\nWaktu  : {si.get('signed_at', '-')}\nPesan  : {si.get('message', '-')}"
    elif not durl:
        for enc in ('utf-8', 'latin-1'):
            try:
                dec = raw_bytes.decode(enc)
                if '\x00' not in dec:
                    txt = dec[:20000] + ('\n\n... [dipotong]' if len(dec) > 20000 else '')
                    break
            except Exception: pass
    hx = raw_bytes[:512].hex(' ') + (' ...' if len(raw_bytes) > 512 else '')
    return {'title': mode_label, 'filename': display_name, 'enc_filename': enc_filename, 'mime': mime, 'size': len(raw_bytes), 'text_content': txt, 'data_url': durl, 'hex_preview': hx}

def build_encrypted_preview(enc_filename: str):
    with open(os.path.join(app.config['UPLOAD_FOLDER'], enc_filename), 'rb') as f: r = f.read()
    b64 = base64.b64encode(r[:4000]).decode('utf-8') + ('... [truncated]' if len(r) > 4000 else '')
    return {'title': 'Isi File Terenkripsi (Ciphertext / .enc)', 'filename': enc_filename, 'enc_filename': enc_filename, 'mime': 'application/octet-stream', 'size': len(r), 'text_content': b64, 'data_url': None, 'hex_preview': r[:512].hex(' ') + (' ...' if len(r) > 512 else '')}

def decrypt_to_bytes(enc_filename: str, aes_key: bytes) -> bytes:
    fp = os.path.join(app.config['UPLOAD_FOLDER'], enc_filename)
    if not os.path.exists(fp): raise FileNotFoundError(f'file "{enc_filename}" gak ketemu.')
    if len(aes_key) not in (16, 24, 32): raise ValueError(f'panjang kunci aes gak valid ({len(aes_key)} bytes).')
    _, payload = extract_aes_key_and_payload(fp)
    if len(payload) < 32: raise ValueError('payload rusak.')
    return unpad(AES.new(aes_key, AES.MODE_CBC, iv=payload[:16]).decrypt(payload[16:]), AES.block_size)

def send_decrypted_file(enc_filename: str, aes_key: bytes):
    out_name = 'decrypted_' + clean_orig_filename(enc_filename)
    with open(os.path.join(app.config['UPLOAD_FOLDER'], out_name), 'wb') as f: f.write(decrypt_to_bytes(enc_filename, aes_key))
    return send_from_directory(app.config['UPLOAD_FOLDER'], out_name, as_attachment=True)

def build_user_access_summary(current_user: str, other_users: list):
    summary = {}
    for tu in other_users:
        app_f, pend, has_r = [], 0, False
        for req in shared_requests:
            if req.get('requester') == current_user and req.get('target') == tu:
                has_r = True
                if req.get('status') == 'Pending': pend += 1
                elif req.get('status') == 'Approved':
                    for item in (req.get('granted_files') if isinstance(req.get('granted_files'), list) else [{'filename': req.get('filename')}]):
                        fn = item.get('filename') if isinstance(item, dict) else item
                        if fn and fn not in app_f: app_f.append(fn)
        summary[tu] = {'approved_files': app_f, 'pending_count': pend, 'has_any_req': has_r}
    return summary

@app.route('/login', methods=['GET', 'POST'])
def login():
    err = None
    if request.method == 'POST':
        u, pw = (request.form.get('username') or '').strip().lower(), request.form.get('password') or ''
        if u in users_db and users_db[u]['pass'] == pw:
            session['user'] = u
            return redirect(url_for('index'))
        err = 'Username atau password salah! Cek kembali kredensial Anda.'
    return render_template('login.html', error=err, reg_error=None)

@app.route('/register', methods=['POST'])
def register():
    u, pw, lbl = (request.form.get('new_username') or '').strip().lower(), request.form.get('new_password') or '', (request.form.get('user_label') or '').strip()
    if not u or not pw: return render_template('login.html', error=None, reg_error='Username, keterangan username, dan password wajib diisi.')
    if u in users_db: return render_template('login.html', error=None, reg_error='Username tersebut sudah terdaftar, gunakan nama lain.')
    e = generate_user_entry(pw, lbl)
    users_db[u] = {'pass': e['pass'], 'label': e['label'], 'rsa_key': RSA.import_key(e['rsa_private']), 'rsa_public': RSA.import_key(e['rsa_public'])}
    save_users(users_db)
    session['user'] = u
    return redirect(url_for('index'))

@app.route('/logout')
def logout():
    session.pop('user', None)
    return redirect(url_for('login'))

@app.route('/keys/update_private', methods=['POST'])
def update_private_key():
    if 'user' not in session: return redirect(url_for('login'))
    cu, act = session['user'], request.form.get('key_action', 'save_custom')
    if act == 'regen':
        upd, _ = ensure_keys({'pass': users_db[cu]['pass'], 'label': users_db[cu]['label'], 'rsa_private': '', 'rsa_public': ''}, force_regen=True)
        users_db[cu].update({'rsa_key': RSA.import_key(upd['rsa_private']), 'rsa_public': RSA.import_key(upd['rsa_public'])})
        save_users(users_db)
        user_key_notices[cu] = {'ok': True, 'msg': 'rsa-2048 baru dah dibuat & disimpen.'}
        return redirect(url_for('index'))
    cp = (request.form.get('custom_private_key') or '').strip()
    if not cp:
        user_key_notices[cu] = {'ok': False, 'msg': 'private key pem kosong.'}
        return redirect(url_for('index'))
    try:
        po = RSA.import_key(cp)
        if not po.has_private(): raise ValueError('bukan private key rsa.')
        users_db[cu].update({'rsa_key': po, 'rsa_public': po.publickey()})
        save_users(users_db)
        user_key_notices[cu] = {'ok': True, 'msg': 'private key kustom valid & kesimpen.'}
    except Exception as e: user_key_notices[cu] = {'ok': False, 'msg': f'private key gak valid: {e}'}
    return redirect(url_for('index'))

@app.route('/keys/download/<key_type>')
def download_key_pem(key_type):
    if 'user' not in session: return redirect(url_for('login'))
    cu = session['user']
    priv, pub = get_user_pem_pair(cu)
    pem_data, fname = (priv, f'{cu}_rsa_private.pem') if key_type == 'private' else (pub, f'{cu}_rsa_public.pem')
    return Response(pem_data, mimetype='application/x-pem-file', headers={'Content-Disposition': f'attachment; filename={fname}'})

@app.route('/')
def index():
    if 'user' not in session: return redirect(url_for('login'))
    cu = session['user']
    enc_files = [f for f in os.listdir(app.config['UPLOAD_FOLDER']) if f.endswith('.enc')]
    my_files = [f for f in enc_files if files_meta.get(f) == cu]
    others = [u for u in users_db if u != cu]
    req_files = set()
    for r in shared_requests:
        if r.get('requester') == cu:
            if r.get('filename'): req_files.add(r.get('filename'))
            for gf in (r.get('granted_files') or []):
                if gf.get('filename'): req_files.add(gf.get('filename'))
    vlogs = []
    for lg in benchmark_logs:
        en = lg.get('enc_filename')
        own, reqd = lg.get('owner') == cu, en in req_files
        if own or reqd:
            lc = dict(lg)
            lc['relation'] = 'Upload Sendiri' if own else 'Request Akses'
            lc['direct_code'] = encode_direct_code(en, extract_aes_key_and_payload(os.path.join(app.config['UPLOAD_FOLDER'], en))[0]) if own and en and os.path.exists(os.path.join(app.config['UPLOAD_FOLDER'], en)) else None
            vlogs.append(lc)
    my_priv_pem, my_pub_pem = get_user_pem_pair(cu)
    return render_template('dashboard.html', files=enc_files, my_files=my_files, files_meta=files_meta, logs=vlogs, current_user=cu, other_users=others, users_db=users_db, shared_requests=shared_requests, user_access_summary=build_user_access_summary(cu, others), preview=user_previews.get(cu), sig_result=user_sig_results.get(cu), key_notice=user_key_notices.get(cu), my_priv_pem=my_priv_pem, my_pub_pem=my_pub_pem)

@app.route('/upload', methods=['POST'])
def upload_file():
    if 'user' not in session: return redirect(url_for('login'))
    uf = request.files.get('file')
    if not uf or uf.filename == '': return redirect(url_for('index'))
    cu, sign_flag = session['user'], request.form.get('sign_pdf') == '1'
    fn, raw = secure_filename(uf.filename), uf.read()
    sig_info = None
    if fn.lower().endswith('.pdf') and sign_flag:
        raw, sig_info = embed_signature_in_pdf(raw, cu, users_db[cu].get('label', 'pengguna'), users_db[cu]['rsa_key'])
    aes_k = os.urandom(16)
    t0 = time.time()
    c = AES.new(aes_k, AES.MODE_CBC)
    enc_payload = c.iv + c.encrypt(pad(raw, AES.block_size))
    dt = time.time() - t0
    enc_fn = f'{cu}__{fn}.aes.enc'
    with open(os.path.join(app.config['UPLOAD_FOLDER'], enc_fn), 'wb') as f: f.write(aes_k + b':::' + enc_payload)
    files_meta[enc_fn] = cu
    save_files_meta(files_meta)
    benchmark_logs.append({'filename': fn, 'enc_filename': enc_fn, 'owner': cu, 'size': len(raw), 'cipher': 'AES-CBC', 'time': round(dt, 6), 'signed': bool(sig_info)})
    save_json_list(LOGS_FILE, benchmark_logs)
    if sig_info:
        user_sig_results[cu] = {'valid': True, 'status': 'DITANDATANGANI & DISEMATKAN', 'message': f'"{fn}" dah ditandatangani pakai private key "{cu}" & disematkan ke metadata pdf.', 'signer': sig_info['signer'], 'signer_label': sig_info['signer_label'], 'signed_at': sig_info['signed_at'], 'doc_hash': sig_info['doc_hash']}
    user_previews[cu] = build_raw_bytes_preview(raw, fn, 'Plaintext / Dokumen Upload', enc_fn)
    return redirect(url_for('index'))

@app.route('/verify_pdf', methods=['POST'])
def verify_pdf():
    if 'user' not in session: return redirect(url_for('login'))
    cu, up_pdf, enc_t = session['user'], request.files.get('pdf_file'), (request.form.get('enc_pdf_file') or '').strip()
    try:
        if up_pdf and up_pdf.filename:
            res = verify_embedded_pdf_signature(up_pdf.read(), users_db)
            res['source_name'] = secure_filename(up_pdf.filename)
            user_sig_results[cu] = res
            return redirect(url_for('index'))
        if enc_t:
            se, fp = os.path.basename(enc_t), os.path.join(app.config['UPLOAD_FOLDER'], os.path.basename(enc_t))
            if not os.path.exists(fp): return 'File terenkripsi tidak ditemukan.', 404
            ok = (files_meta.get(se) == cu) or any(r.get('requester') == cu and r.get('status') == 'Approved' and (r.get('filename') == se or any(g.get('filename') == se for g in (r.get('granted_files') or []))) for r in shared_requests)
            if not ok: return 'Akses ditolak! Kamu tidak memiliki hak akses untuk memeriksa file ini.', 403
            res = verify_embedded_pdf_signature(decrypt_to_bytes(se, extract_aes_key_and_payload(fp)[0]), users_db)
            res['source_name'] = clean_orig_filename(se)
            user_sig_results[cu] = res
            return redirect(url_for('index'))
        user_sig_results[cu] = {'valid': False, 'status': 'INPUT KOSONG', 'message': 'pilih file pdf atau berkas .enc dulu.'}
        return redirect(url_for('index'))
    except Exception as e:
        user_sig_results[cu] = {'valid': False, 'status': 'GAGAL VERIFIKASI', 'message': str(e)}
        return redirect(url_for('index'))

@app.route('/view_own/<enc_filename>', methods=['POST'])
def view_own(enc_filename):
    if 'user' not in session: return redirect(url_for('login'))
    cu, sn, mode = session['user'], os.path.basename(enc_filename), request.form.get('mode', 'plain')
    if files_meta.get(sn) != cu: return 'Akses ditolak! File ini bukan hasil upload kamu.', 403
    fp = os.path.join(app.config['UPLOAD_FOLDER'], sn)
    if not os.path.exists(fp): return 'File tidak ditemukan.', 404
    try:
        user_previews[cu] = build_encrypted_preview(sn) if mode == 'enc' else build_raw_bytes_preview(decrypt_to_bytes(sn, extract_aes_key_and_payload(fp)[0]), clean_orig_filename(sn), 'Hasil Dekripsi (Plaintext)', sn)
        return redirect(url_for('index'))
    except Exception as e: return f'Gagal menampilkan preview file: {e}'

@app.route('/decrypt_own/<enc_filename>', methods=['POST'])
def decrypt_own(enc_filename):
    if 'user' not in session: return redirect(url_for('login'))
    cu, sn = session['user'], os.path.basename(enc_filename)
    if files_meta.get(sn) != cu: return 'Akses ditolak! File ini bukan hasil upload kamu.', 403
    fp = os.path.join(app.config['UPLOAD_FOLDER'], sn)
    if not os.path.exists(fp): return 'File tidak ditemukan.', 404
    try: return send_decrypted_file(sn, extract_aes_key_and_payload(fp)[0])
    except Exception as e: return f'Gagal mendekripsi file: {e}'

@app.route('/request_data', methods=['POST'])
def request_data():
    if 'user' not in session: return redirect(url_for('login'))
    tu, note, req_u = request.form.get('target_user'), (request.form.get('request_note') or '').strip(), session['user']
    if tu not in users_db or tu == req_u: return redirect(url_for('index'))
    shared_requests.append({'id': len(shared_requests), 'requester': req_u, 'target': tu, 'note': note, 'status': 'Pending', 'granted_files': []})
    save_json_list(REQUESTS_FILE, shared_requests)
    return redirect(url_for('index'))

@app.route('/share_key/<target_requester>/<int:req_id>', methods=['POST'])
def share_key(target_requester, req_id):
    if 'user' not in session: return redirect(url_for('login'))
    cu = session['user']
    if req_id < 0 or req_id >= len(shared_requests): return 'Request tidak ditemukan!', 404
    ri = shared_requests[req_id]
    if ri['target'] != cu or ri['requester'] != target_requester: return 'Akses ditolak! Hanya target yang diminta yang bisa menyetujui request ini.', 403
    if target_requester not in users_db: return 'Akun peminta tidak ditemukan!'
    sel = request.form.getlist('files_to_share') or ([request.form.get('file_to_share')] if request.form.get('file_to_share') else [])
    if not sel: return 'Pilih minimal satu file milikmu yang ingin dibagikan!'
    rpub, granted = users_db[target_requester]['rsa_public'], []
    for fn in sel:
        fp = os.path.join(app.config['UPLOAD_FOLDER'], fn)
        if not os.path.exists(fp): return f'File "{fn}" tidak ditemukan di server!'
        if files_meta.get(fn) != cu: return f'Akses ditolak! File "{fn}" bukan milikmu.', 403
        aes_k, _ = extract_aes_key_and_payload(fp)
        try: ek = base64.b64encode(PKCS1_v1_5.new(rpub).encrypt(aes_k)).decode('utf-8')
        except Exception as e: return f'Gagal mengenkripsi kunci dengan RSA untuk "{fn}": {e}'
        granted.append({'filename': fn, 'encrypted_key': ek})
    shared_requests[req_id].update({'status': 'Approved', 'granted_files': granted, 'filename': granted[0]['filename'], 'encrypted_key': granted[0]['encrypted_key']})
    save_json_list(REQUESTS_FILE, shared_requests)
    return redirect(url_for('index'))

@app.route('/decrypt_shared', methods=['POST'])
def decrypt_shared():
    if 'user' not in session: return redirect(url_for('login'))
    cu, code, fn, act = session['user'], (request.form.get('encrypted_key') or '').replace('\n', '').replace('\r', '').strip(), (request.form.get('filename') or '').strip(), request.form.get('action', 'download')
    try:
        if code.startswith('DIR:'):
            tf, aes_k = decode_direct_code(code)
            se = os.path.basename(tf)
        else:
            if not fn: return 'Pilih berkas yang sudah disetujui dulu jika memakai kode kunci RSA dari request.'
            se = os.path.basename(fn)
            ok = any(r.get('requester') == cu and r.get('status') == 'Approved' and (r.get('filename') == se or any(g.get('filename') == se for g in (r.get('granted_files') or []))) for r in shared_requests)
            if not ok: return 'Akses ditolak! Berkas ini belum disetujui (di-acc) untuk akun kamu.', 403
            sent = os.urandom(16)
            dk = PKCS1_v1_5.new(users_db[cu]['rsa_key']).decrypt(base64.b64decode(code), sent)
            if not dk or dk == sent or len(dk) not in (16, 24, 32): raise ValueError('kunci rsa gak cocok.')
            aes_k = dk
        if act == 'view':
            user_previews[cu] = build_raw_bytes_preview(decrypt_to_bytes(se, aes_k), clean_orig_filename(se), 'Hasil Dekripsi Bersama', se)
            return redirect(url_for('index'))
        return send_decrypted_file(se, aes_k)
    except Exception as e:
        return f'Gagal mendekripsi file "{fn or "otomatis"}"! Pastikan file dan kunci RSA sesuai. (Detail: {e})'

if __name__ == '__main__':
    app.run(debug=True)