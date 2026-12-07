import os
import glob
import re
import socket
import sqlite3
import subprocess
import secrets
import ipaddress
import io
import base64
import time
import threading
from functools import wraps
from datetime import datetime, timedelta

import qrcode
from flask import (Flask, render_template, request, redirect,
                   url_for, session, send_file, flash, abort, jsonify,
                   Response, stream_with_context)
from werkzeug.security import generate_password_hash, check_password_hash

import mikrotik_config as mkcfg

app = Flask(__name__)
app.secret_key = os.environ.get('SECRET_KEY', secrets.token_hex(32))
REPO_URL = os.environ.get('REPO_URL', 'https://github.com/brumarx/wg-manager')
app.permanent_session_lifetime = timedelta(days=30)  # "Manter sessão iniciada"
app.config['SESSION_COOKIE_HTTPONLY'] = True
app.config['SESSION_COOKIE_SAMESITE'] = 'Lax'


@app.template_filter('fmt_bytes')
def fmt_bytes(n):
    n = int(n or 0)
    if n == 0:
        return '—'
    for unit in ['B', 'KB', 'MB', 'GB', 'TB']:
        if n < 1024:
            return f'{n:.1f} {unit}' if unit != 'B' else f'{n} B'
        n /= 1024
    return f'{n:.1f} PB'


@app.template_filter('ts_ago')
def ts_ago(ts):
    ts = int(ts or 0)
    if not ts:
        return 'Nunca'
    diff = int(time.time()) - ts
    if diff < 60:
        return 'agora mesmo'
    if diff < 3600:
        return f'{diff // 60} min atrás'
    if diff < 86400:
        return f'{diff // 3600}h atrás'
    return f'{diff // 86400}d atrás'

DB_PATH = os.path.join(os.path.dirname(__file__), 'wg_manager.db')
WG_DIR = '/etc/wireguard'
PUBLIC_IP = os.environ.get('WG_HOST', '152.92.137.58')
LAN_NETWORK = os.environ.get('LAN_NETWORK', '192.168.1.0/24')

# ---------------------------------------------------------------------------
# MikroTik (o WireGuard corre no router, não localmente)
# ---------------------------------------------------------------------------

import paramiko

WG_IFACE = 'wg0'
MIKROTIK_HOST = os.environ.get('MIKROTIK_HOST', '192.168.1.1')
MIKROTIK_PORT = int(os.environ.get('MIKROTIK_SSH_PORT', '22'))
MIKROTIK_USER = os.environ.get('MIKROTIK_USER', 'brmx')
MIKROTIK_PASS = os.environ.get('MIKROTIK_PASS', '')

_ROS_DURATION_RE = re.compile(
    r'^(?:(\d+)d)?(\d{1,3}):(\d{2}):(\d{2})$'
)


def _ros_escape(s):
    """Escapa uma string para uso seguro dentro de um script RouterOS entre aspas."""
    s = str(s or '')
    s = s.replace('\\', '\\\\').replace('"', '\\"')
    s = s.replace('\r', ' ').replace('\n', ' ').replace('$', '')
    return s


# Abrir uma ligação SSH ao hEX demora ~1,2 s; reutilizar uma aberta ~0,01 s.
# Por isso mantém-se uma única ligação partilhada (protegida por um lock).
_ssh_lock = threading.Lock()
_ssh_client = None


def _ssh_reset():
    global _ssh_client
    if _ssh_client is not None:
        try:
            _ssh_client.close()
        except Exception:
            pass
    _ssh_client = None


def _ssh_get():
    global _ssh_client
    transport = _ssh_client.get_transport() if _ssh_client else None
    if transport is None or not transport.is_active():
        _ssh_reset()
        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        client.connect(MIKROTIK_HOST, port=MIKROTIK_PORT, username=MIKROTIK_USER,
                       password=MIKROTIK_PASS, timeout=8, look_for_keys=False,
                       allow_agent=False)
        client.get_transport().set_keepalive(30)
        _ssh_client = client
    return _ssh_client


def mikrotik_run(script, timeout=15):
    """Executa um script RouterOS via SSH e devolve o stdout (texto)."""
    with _ssh_lock:
        # Só se repete quando a falha é a abrir o canal (ligação antiga caída);
        # depois de o comando ser enviado não se repete, para não o correr 2 vezes.
        for attempt in (1, 2):
            try:
                _, stdout, _ = _ssh_get().exec_command(script, timeout=timeout)
                break
            except (paramiko.SSHException, OSError, EOFError):
                _ssh_reset()
                if attempt == 2:
                    raise
        try:
            return stdout.read().decode('utf-8', 'replace')
        except Exception:
            _ssh_reset()
            raise


def mikrotik_run_confirm(script):
    """Executa um comando que pede confirmação ("[y/N]") e responde "y".
    Usado para reiniciar/restaurar: a ligação cai logo a seguir, por isso
    não se espera pela saída e a ligação partilhada é descartada."""
    with _ssh_lock:
        try:
            stdin, _, _ = _ssh_get().exec_command(script, timeout=5)
            stdin.write('y\n')
            stdin.flush()
            time.sleep(2)
        except Exception:
            pass
        finally:
            _ssh_reset()


def router_sftp_read(path):
    """Lê um ficheiro da flash do router por SFTP (para descarregar backups)."""
    with _ssh_lock:
        sftp = _ssh_get().open_sftp()
        try:
            with sftp.open(path, 'rb') as f:
                return f.read()
        finally:
            sftp.close()


def parse_ros_duration(s):
    """Converte '[Xd]HH:MM:SS' (formato RouterOS) em segundos. Vazio -> 0."""
    s = (s or '').strip()
    if not s:
        return 0
    m = _ROS_DURATION_RE.match(s)
    if not m:
        return 0
    d, h, mi, se = (int(g) if g else 0 for g in m.groups())
    return d * 86400 + h * 3600 + mi * 60 + se


# ---------------------------------------------------------------------------
# Database
# ---------------------------------------------------------------------------

def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_db()
    conn.executescript('''
        CREATE TABLE IF NOT EXISTS admin (
            id INTEGER PRIMARY KEY,
            username TEXT UNIQUE NOT NULL,
            password_hash TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS peers (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT UNIQUE NOT NULL,
            private_key TEXT NOT NULL,
            public_key TEXT NOT NULL,
            preshared_key TEXT NOT NULL,
            ip_address TEXT UNIQUE NOT NULL,
            enabled INTEGER NOT NULL DEFAULT 1,
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS peer_stats (
            peer_id INTEGER PRIMARY KEY,
            total_rx INTEGER NOT NULL DEFAULT 0,
            total_tx INTEGER NOT NULL DEFAULT 0,
            session_rx INTEGER NOT NULL DEFAULT 0,
            session_tx INTEGER NOT NULL DEFAULT 0,
            last_handshake INTEGER NOT NULL DEFAULT 0,
            updated_at TEXT NOT NULL DEFAULT '',
            FOREIGN KEY (peer_id) REFERENCES peers(id) ON DELETE CASCADE
        );
        CREATE TABLE IF NOT EXISTS wol_machines (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            mac TEXT UNIQUE NOT NULL
        );
        CREATE TABLE IF NOT EXISTS audit_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ts TEXT NOT NULL,
            admin TEXT NOT NULL,
            action TEXT NOT NULL,
            details TEXT NOT NULL DEFAULT ''
        );
        CREATE TABLE IF NOT EXISTS sec_events (
            ts TEXT NOT NULL,
            src TEXT NOT NULL,
            sport TEXT NOT NULL DEFAULT '',
            dst TEXT NOT NULL DEFAULT '',
            dport TEXT NOT NULL DEFAULT '',
            proto TEXT NOT NULL,
            target TEXT NOT NULL,
            PRIMARY KEY (ts, src, sport, dport, proto)
        );
        CREATE INDEX IF NOT EXISTS sec_events_ts ON sec_events(ts);
        CREATE TABLE IF NOT EXISTS ip_info (
            ip TEXT PRIMARY KEY,
            ptr TEXT NOT NULL DEFAULT '',
            org TEXT NOT NULL DEFAULT '',
            country TEXT NOT NULL DEFAULT '',
            ts TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS mac_vendor (
            oui TEXT PRIMARY KEY,
            company TEXT NOT NULL DEFAULT '',
            country TEXT NOT NULL DEFAULT '',
            ts TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS devices_seen (
            mac TEXT PRIMARY KEY,
            first_seen TEXT NOT NULL,
            last_seen TEXT NOT NULL,
            ip TEXT NOT NULL DEFAULT '',
            name TEXT NOT NULL DEFAULT ''
        );
        CREATE TABLE IF NOT EXISTS sec_logins (
            ts TEXT NOT NULL,
            user TEXT NOT NULL,
            ip TEXT NOT NULL,
            via TEXT NOT NULL,
            ok INTEGER NOT NULL,
            PRIMARY KEY (ts, user, ip, via)
        );
        CREATE TABLE IF NOT EXISTS traffic_daily (
            peer_id INTEGER NOT NULL,
            day TEXT NOT NULL,
            rx INTEGER NOT NULL DEFAULT 0,
            tx INTEGER NOT NULL DEFAULT 0,
            PRIMARY KEY (peer_id, day)
        );
    ''')
    conn.commit()
    conn.close()


def migrate_db():
    """Adiciona colunas novas a bases de dados já existentes (idempotente)."""
    conn = get_db()
    cols_peers = {r['name'] for r in conn.execute('PRAGMA table_info(peers)')}
    if 'expires_at' not in cols_peers:
        conn.execute("ALTER TABLE peers ADD COLUMN expires_at TEXT")
    if 'full_tunnel' not in cols_peers:
        conn.execute("ALTER TABLE peers ADD COLUMN full_tunnel INTEGER NOT NULL DEFAULT 1")
    cols_stats = {r['name'] for r in conn.execute('PRAGMA table_info(peer_stats)')}
    if 'was_online' not in cols_stats:
        conn.execute("ALTER TABLE peer_stats ADD COLUMN was_online INTEGER NOT NULL DEFAULT 0")
    conn.commit()
    conn.close()


def log_action(action, details=''):
    conn = get_db()
    conn.execute(
        'INSERT INTO audit_log (ts, admin, action, details) VALUES (?, ?, ?, ?)',
        (datetime.now().isoformat(timespec='seconds'), session.get('user', '?'), action, details)
    )
    conn.commit()
    conn.close()


def send_telegram(text):
    """Envia notificação por Telegram (silencioso se não configurado)."""
    token = os.environ.get('TELEGRAM_TOKEN', '')
    chat_id = os.environ.get('TELEGRAM_CHAT_ID', '')
    if not token or not chat_id:
        return
    try:
        import urllib.request
        import urllib.parse
        url = f'https://api.telegram.org/bot{token}/sendMessage'
        data = urllib.parse.urlencode({'chat_id': chat_id, 'text': text}).encode()
        urllib.request.urlopen(urllib.request.Request(url, data=data), timeout=5)
    except Exception:
        pass


def check_expirations():
    """Desativa peers cuja data de expiração já passou."""
    today = datetime.now().date().isoformat()
    conn = get_db()
    expired = conn.execute(
        'SELECT * FROM peers WHERE enabled=1 AND expires_at IS NOT NULL AND expires_at != "" AND expires_at < ?',
        (today,)
    ).fetchall()
    conn.close()
    if not expired:
        return
    iface = detect_interface()
    for peer in expired:
        peer = dict(peer)
        conn = get_db()
        conn.execute('UPDATE peers SET enabled=0 WHERE id=?', (peer['id'],))
        conn.commit()
        conn.close()
        wg_set_peer_enabled(iface, peer, False)
        log_action('expirar', f'"{peer["name"]}" desativado automaticamente (expirou em {peer["expires_at"]})')


# ---------------------------------------------------------------------------
# WireGuard helpers
# ---------------------------------------------------------------------------

def detect_interface():
    return WG_IFACE


def parse_server_config(iface):
    cfg = {'private_key': '', 'public_key': '', 'address': '10.8.0.1/24',
           'listen_port': 51820}
    # Nota: no RouterOS, via SSH não-interativo, cada linha corre como um
    # script à parte — variáveis :local não sobrevivem entre linhas, por
    # isso tem de ir tudo junto numa única linha (ou dentro de um bloco {}).
    script = (
        f':local pub [/interface wireguard get [find name="{iface}"] public-key]; '
        f':local lp [/interface wireguard get [find name="{iface}"] listen-port]; '
        f':local addr [/ip address get [find interface="{iface}"] address]; '
        f':put ($pub . "|" . $lp . "|" . $addr)\n'
    )
    try:
        out = mikrotik_run(script).strip()
        parts = out.split('|')
        if len(parts) >= 3 and parts[0]:
            cfg['public_key'] = parts[0].strip()
            cfg['listen_port'] = int(parts[1].strip())
            cfg['address'] = parts[2].strip()
    except Exception:
        pass
    return cfg


def generate_keypair():
    priv = subprocess.run(['wg', 'genkey'], capture_output=True, text=True).stdout.strip()
    pub = subprocess.run(['wg', 'pubkey'], input=priv,
                         capture_output=True, text=True).stdout.strip()
    psk = subprocess.run(['wg', 'genpsk'], capture_output=True, text=True).stdout.strip()
    return priv, pub, psk


def next_available_ip(iface):
    cfg = parse_server_config(iface)
    network = ipaddress.ip_interface(cfg['address']).network
    server_ip = str(ipaddress.ip_interface(cfg['address']).ip)

    conn = get_db()
    used = {row['ip_address'] for row in conn.execute('SELECT ip_address FROM peers')}
    conn.close()

    for host in network.hosts():
        ip = str(host)
        if ip != server_ip and ip not in used:
            return ip
    return None


def build_client_config(peer, iface):
    cfg = parse_server_config(iface)
    network = ipaddress.ip_interface(cfg['address']).network
    prefix = network.prefixlen
    if peer.get('full_tunnel', 1):
        allowed = '0.0.0.0/0, ::/0'
    else:
        # Split-tunnel: só a rede local (LAN + VPN), sem encaminhar a internet pelo servidor.
        allowed = f'{LAN_NETWORK}, {network}'
    return (
        f"[Interface]\n"
        f"PrivateKey = {peer['private_key']}\n"
        f"Address = {peer['ip_address']}/{prefix}\n"
        f"DNS = 1.1.1.1\n\n"
        f"[Peer]\n"
        f"PublicKey = {cfg['public_key']}\n"
        f"PresharedKey = {peer['preshared_key']}\n"
        f"Endpoint = {PUBLIC_IP}:{cfg['listen_port']}\n"
        f"AllowedIPs = {allowed}\n"
        f"PersistentKeepalive = 25\n"
    )


def wg_add_peer(iface, peer):
    name = _ros_escape(peer.get('name', ''))
    pub = _ros_escape(peer['public_key'])
    psk = _ros_escape(peer['preshared_key'])
    ip = _ros_escape(peer['ip_address'])
    script = (
        f'/interface wireguard peers add interface={iface} '
        f'public-key="{pub}" preshared-key="{psk}" '
        f'allowed-address="{ip}/32" persistent-keepalive=25s comment="{name}"\n'
    )
    mikrotik_run(script)


def wg_peer_exists(public_key):
    pub = _ros_escape(public_key)
    out = mikrotik_run(
        f':put ([:len [/interface wireguard peers find where public-key="{pub}"]] > 0)\n'
    ).strip()
    return out == 'true'


def wg_rename_peer(iface, public_key, name):
    pub = _ros_escape(public_key)
    nm = _ros_escape(name)
    mikrotik_run(f'/interface wireguard peers set [find public-key="{pub}"] comment="{nm}"\n')


def wg_remove_peer(iface, public_key):
    pub = _ros_escape(public_key)
    mikrotik_run(f'/interface wireguard peers remove [find public-key="{pub}"]\n')


def wg_set_peer_enabled(iface, peer, enabled):
    """Ativa/desativa um peer no Mikrotik (disabled=yes/no). Cria-o se não existir."""
    if enabled and not wg_peer_exists(peer['public_key']):
        wg_add_peer(iface, peer)
        return
    pub = _ros_escape(peer['public_key'])
    val = 'no' if enabled else 'yes'
    mikrotik_run(f'/interface wireguard peers set [find public-key="{pub}"] disabled={val}\n')


def _persist_config(iface):
    # RouterOS guarda a própria configuração automaticamente; nada a fazer.
    pass


def wg_stats(iface):
    """Retorna dict public_key -> {rx, tx, last_handshake, endpoint} da sessão actual."""
    # Nota: tem de ir tudo numa única linha — o SSH não-interativo do
    # RouterOS trata cada '\n' como um script novo e independente, mesmo
    # a meio de um bloco {} (a chave não "segura" entre linhas).
    script = (
        f':foreach i in=[/interface wireguard peers find where interface="{iface}"] do={{'
        f':local pk [/interface wireguard peers get $i public-key]; '
        f':local rx [/interface wireguard peers get $i rx]; '
        f':local tx [/interface wireguard peers get $i tx]; '
        f':local lh [/interface wireguard peers get $i last-handshake]; '
        f':local ep [/interface wireguard peers get $i current-endpoint-address]; '
        f':local epp [/interface wireguard peers get $i current-endpoint-port]; '
        f':put ($pk . "|" . $rx . "|" . $tx . "|" . $lh . "|" . $ep . "|" . $epp)'
        f'}}\n'
    )
    stats = {}
    try:
        out = mikrotik_run(script)
        for line in out.splitlines():
            line = line.strip()
            if not line or '|' not in line:
                continue
            parts = line.split('|')
            if len(parts) < 6:
                continue
            pub_key, rx, tx, lh, ep, epp = parts[:6]
            if not pub_key:
                continue
            endpoint = f'{ep}:{epp}' if ep else None
            age = parse_ros_duration(lh)
            last_hs = int(time.time()) - age if lh else 0
            stats[pub_key] = {
                'rx': int(rx) if rx.isdigit() else 0,
                'tx': int(tx) if tx.isdigit() else 0,
                'last_handshake': last_hs,
                'endpoint': endpoint,
            }
    except Exception:
        pass
    return stats


def update_peer_stats(iface, live=None):
    """Lê contadores do wg e acumula na BD (detecta resets por reinício do serviço).
    Aceita `live` já lido para evitar uma segunda ida ao router."""
    if live is None:
        live = wg_stats(iface)
    if not live:
        return
    conn = get_db()
    peers = conn.execute('SELECT id, name, public_key FROM peers').fetchall()
    now_str = datetime.now().isoformat(timespec='seconds')
    today = datetime.now().date().isoformat()
    now = time.time()
    for peer in peers:
        s = live.get(peer['public_key'])
        if not s:
            continue
        is_online = s['last_handshake'] > 0 and (now - s['last_handshake']) < 180
        row = conn.execute('SELECT * FROM peer_stats WHERE peer_id=?', (peer['id'],)).fetchone()
        if row:
            # Detectar reset: se live < sessão anterior, o serviço reiniciou
            prev_rx = row['session_rx']
            prev_tx = row['session_tx']
            if s['rx'] < prev_rx or s['tx'] < prev_tx:
                # Reinício — guarda o que havia e começa nova sessão
                new_total_rx = row['total_rx'] + prev_rx
                new_total_tx = row['total_tx'] + prev_tx
            else:
                new_total_rx = row['total_rx']
                new_total_tx = row['total_tx']
            if is_online and not row['was_online']:
                send_telegram(f'🔌 "{peer["name"]}" ligou-se à VPN.')
            conn.execute(
                'UPDATE peer_stats SET total_rx=?, total_tx=?, session_rx=?, session_tx=?, '
                'last_handshake=?, updated_at=?, was_online=? WHERE peer_id=?',
                (new_total_rx, new_total_tx, s['rx'], s['tx'],
                 s['last_handshake'], now_str, int(is_online), peer['id'])
            )
            conn.execute(
                'INSERT INTO traffic_daily (peer_id, day, rx, tx) VALUES (?, ?, ?, ?) '
                'ON CONFLICT(peer_id, day) DO UPDATE SET rx=excluded.rx, tx=excluded.tx',
                (peer['id'], today, new_total_rx + s['rx'], new_total_tx + s['tx'])
            )
        else:
            if is_online:
                send_telegram(f'🔌 "{peer["name"]}" ligou-se à VPN.')
            conn.execute(
                'INSERT INTO peer_stats (peer_id, total_rx, total_tx, session_rx, session_tx, '
                'last_handshake, updated_at, was_online) VALUES (?, 0, 0, ?, ?, ?, ?, ?)',
                (peer['id'], s['rx'], s['tx'], s['last_handshake'], now_str, int(is_online))
            )
    conn.commit()
    conn.close()


def import_peers_from_conf(iface):
    """Sincroniza para a BD local os peers que já existem no Mikrotik
    (ex.: criados diretamente no Winbox) mas ainda não estão aqui."""
    script = (
        f':foreach i in=[/interface wireguard peers find where interface="{iface}"] do={{'
        f':local pk [/interface wireguard peers get $i public-key]; '
        f':local psk [/interface wireguard peers get $i preshared-key]; '
        f':local aa [/interface wireguard peers get $i allowed-address]; '
        f':local cm [/interface wireguard peers get $i comment]; '
        f':put ($pk . "|" . $psk . "|" . $aa . "|" . $cm)'
        f'}}\n'
    )
    try:
        out = mikrotik_run(script)
    except Exception as exc:
        return 0, f'Erro a ligar ao Mikrotik: {exc}'

    conn = get_db()
    imported = 0
    idx = 0
    for line in out.splitlines():
        line = line.strip()
        if not line or '|' not in line:
            continue
        idx += 1
        parts = line.split('|', 3)
        if len(parts) < 3:
            continue
        pub_key = parts[0]
        psk = parts[1]
        allowed = parts[2]
        comment = parts[3] if len(parts) > 3 else ''
        if not pub_key or not allowed:
            continue
        try:
            ip = str(ipaddress.ip_interface(allowed.split(',')[0].strip()).ip)
        except ValueError:
            continue
        if conn.execute('SELECT 1 FROM peers WHERE public_key=?', (pub_key,)).fetchone():
            continue
        name = comment or f'peer-{idx}'
        base, n = name, 1
        while conn.execute('SELECT 1 FROM peers WHERE name=?', (name,)).fetchone():
            name = f'{base}-{n}'
            n += 1
        try:
            conn.execute(
                'INSERT INTO peers (name, private_key, public_key, preshared_key, ip_address, enabled, created_at) '
                'VALUES (?, ?, ?, ?, ?, 1, ?)',
                (name, '', pub_key, psk, ip,
                 datetime.now().isoformat(timespec='seconds'))
            )
            imported += 1
        except sqlite3.IntegrityError:
            pass
    conn.commit()
    conn.close()
    return imported, None


AUTO_SYNC_INTERVAL = 60  # segundos entre sincronizações automáticas
_last_auto_sync = 0.0


def auto_sync_peers(iface):
    """Importa peers novos do Mikrotik ao abrir o painel, no máximo uma vez
    por AUTO_SYNC_INTERVAL. Falhas são silenciosas (o botão manual mostra o erro)."""
    global _last_auto_sync
    if time.time() - _last_auto_sync < AUTO_SYNC_INTERVAL:
        return
    _last_auto_sync = time.time()
    count, err = import_peers_from_conf(iface)
    if not err and count:
        log_action('sincronizar', f'{count} peer(s) importados do Mikrotik (automático)')
        flash(f'{count} peer(s) novo(s) encontrado(s) no Mikrotik e adicionado(s).')


# ---------------------------------------------------------------------------
# Auth
# ---------------------------------------------------------------------------

def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if 'user' not in session:
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated


# ---------------------------------------------------------------------------
# CSRF (proteção simples baseada em token de sessão, sem dependências extra)
# ---------------------------------------------------------------------------

def get_csrf_token():
    if 'csrf_token' not in session:
        session['csrf_token'] = secrets.token_hex(32)
    return session['csrf_token']


@app.context_processor
def inject_csrf_token():
    return {'csrf_token': get_csrf_token(), 'server_name': socket.gethostname(),
            'repo_url': REPO_URL}


@app.before_request
def check_csrf():
    if request.method == 'POST' and request.endpoint not in ('login', 'setup'):
        sent = request.form.get('csrf_token', '')
        expected = session.get('csrf_token', '')
        if not expected or not secrets.compare_digest(sent, expected):
            abort(403)


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------

@app.route('/setup', methods=['GET', 'POST'])
def setup():
    conn = get_db()
    if conn.execute('SELECT COUNT(*) FROM admin').fetchone()[0] > 0:
        conn.close()
        return redirect(url_for('login'))
    conn.close()

    if request.method == 'POST':
        username = request.form['username'].strip()
        password = request.form['password']
        if not username or not password:
            flash('Preenche todos os campos.')
            return render_template('setup.html')
        conn = get_db()
        conn.execute('INSERT INTO admin (username, password_hash) VALUES (?, ?)',
                     (username, generate_password_hash(password)))
        conn.commit()
        conn.close()
        flash('Conta criada. Faz login.')
        return redirect(url_for('login'))
    return render_template('setup.html')


@app.route('/login', methods=['GET', 'POST'])
def login():
    conn = get_db()
    if conn.execute('SELECT COUNT(*) FROM admin').fetchone()[0] == 0:
        conn.close()
        return redirect(url_for('setup'))
    conn.close()

    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']
        conn = get_db()
        row = conn.execute('SELECT * FROM admin WHERE username=?', (username,)).fetchone()
        conn.close()
        if row and check_password_hash(row['password_hash'], password):
            session['user'] = username
            session.permanent = bool(request.form.get('remember'))
            log_action('login', 'sessão iniciada')
            return redirect(url_for('dashboard'))
        flash('Utilizador ou password incorretos.')
        return render_template('login.html', username=username)
    return render_template('login.html')


@app.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('login'))


@app.route('/')
@login_required
def dashboard():
    iface = detect_interface()
    check_expirations()
    auto_sync_peers(iface)
    live = wg_stats(iface)
    update_peer_stats(iface, live)
    now = time.time()
    active_keys = {k for k, v in live.items()
                   if v['last_handshake'] > 0 and (now - v['last_handshake']) < 180}
    conn = get_db()
    peers = conn.execute('SELECT * FROM peers ORDER BY created_at DESC').fetchall()
    conn.close()
    peers = [dict(p) for p in peers]
    today = datetime.now().date().isoformat()
    for p in peers:
        p['online'] = p['public_key'] in active_keys
        p['expired'] = bool(p['expires_at']) and p['expires_at'] < today
    server = parse_server_config(iface)
    return render_template('dashboard.html', peers=peers, iface=iface,
                           server=server, public_ip=PUBLIC_IP)


def peer_daily_history(peer_id, days=14):
    """Devolve lista de (dia, bytes_do_dia) para os últimos N dias, a partir dos
    snapshots acumulados em traffic_daily (delta entre dias consecutivos)."""
    conn = get_db()
    rows = conn.execute(
        'SELECT day, rx, tx FROM traffic_daily WHERE peer_id=? ORDER BY day', (peer_id,)
    ).fetchall()
    conn.close()
    history = []
    prev = None
    for r in rows:
        total = r['rx'] + r['tx']
        delta = max(0, total - prev) if prev is not None else 0
        history.append({'day': r['day'], 'bytes': delta})
        prev = total
    return history[-days:]


@app.route('/stats')
@login_required
def stats_page():
    iface = detect_interface()
    live = wg_stats(iface)
    update_peer_stats(iface, live)
    conn = get_db()
    peers = conn.execute('SELECT * FROM peers ORDER BY name').fetchall()
    rows = conn.execute('SELECT * FROM peer_stats').fetchall()
    conn.close()

    stats_by_peer = {r['peer_id']: dict(r) for r in rows}
    peers = [dict(p) for p in peers]
    now = time.time()
    for p in peers:
        s = stats_by_peer.get(p['id'], {})
        lv = live.get(p['public_key'], {})
        total_rx = s.get('total_rx', 0) + s.get('session_rx', 0)
        total_tx = s.get('total_tx', 0) + s.get('session_tx', 0)
        last_hs = s.get('last_handshake', 0)
        p['total_rx'] = total_rx
        p['total_tx'] = total_tx
        p['last_handshake'] = last_hs
        p['endpoint'] = lv.get('endpoint')
        p['online'] = last_hs > 0 and (now - last_hs) < 180
        history = peer_daily_history(p['id'])
        p['history_max'] = max([h['bytes'] for h in history], default=0) or 1
        p['history'] = history

    return render_template('stats.html', peers=peers, iface=iface, public_ip=PUBLIC_IP)


@app.route('/api/stats')
@login_required
def api_stats():
    iface = detect_interface()
    live = wg_stats(iface)
    update_peer_stats(iface, live)
    conn = get_db()
    peers = conn.execute('SELECT id, public_key FROM peers').fetchall()
    rows = conn.execute('SELECT * FROM peer_stats').fetchall()
    conn.close()
    stats_by_peer = {r['peer_id']: dict(r) for r in rows}
    now = time.time()
    result = {}
    for peer in peers:
        s = stats_by_peer.get(peer['id'], {})
        lv = live.get(peer['public_key'], {})
        last_hs = s.get('last_handshake', 0)
        result[peer['id']] = {
            'rx': s.get('total_rx', 0) + s.get('session_rx', 0),
            'tx': s.get('total_tx', 0) + s.get('session_tx', 0),
            'last_handshake': last_hs,
            'online': last_hs > 0 and (now - last_hs) < 180,
            'endpoint': lv.get('endpoint'),
        }
    return jsonify(result)


@app.route('/peer/add', methods=['POST'])
@login_required
def add_peer():
    name = request.form['name'].strip()
    if not name:
        flash('Nome obrigatório.')
        return redirect(url_for('dashboard'))
    expires_at = request.form.get('expires_at', '').strip()
    full_tunnel = 1 if request.form.get('full_tunnel', '1') == '1' else 0

    iface = detect_interface()
    ip = next_available_ip(iface)
    if not ip:
        flash('Sem IPs disponíveis na subnet.')
        return redirect(url_for('dashboard'))

    priv, pub, psk = generate_keypair()
    conn = get_db()
    try:
        conn.execute(
            'INSERT INTO peers (name, private_key, public_key, preshared_key, ip_address, enabled, '
            'created_at, expires_at, full_tunnel) VALUES (?, ?, ?, ?, ?, 1, ?, ?, ?)',
            (name, priv, pub, psk, ip, datetime.now().isoformat(timespec='seconds'),
             expires_at or None, full_tunnel)
        )
        conn.commit()
        peer = dict(conn.execute('SELECT * FROM peers WHERE public_key=?', (pub,)).fetchone())
        wg_add_peer(iface, peer)
        log_action('criar_peer', f'"{name}" ({ip})')
        flash(f'Utilizador "{name}" criado com IP {ip}.')
    except sqlite3.IntegrityError:
        flash(f'Já existe um utilizador com o nome "{name}".')
    finally:
        conn.close()
    return redirect(url_for('dashboard'))


@app.route('/peer/<int:peer_id>/toggle', methods=['POST'])
@login_required
def toggle_peer(peer_id):
    iface = detect_interface()
    conn = get_db()
    peer = conn.execute('SELECT * FROM peers WHERE id=?', (peer_id,)).fetchone()
    if not peer:
        abort(404)
    peer = dict(peer)
    new_state = 0 if peer['enabled'] else 1
    conn.execute('UPDATE peers SET enabled=? WHERE id=?', (new_state, peer_id))
    conn.commit()
    conn.close()

    wg_set_peer_enabled(iface, peer, bool(new_state))
    log_action('ativar' if new_state else 'desativar', f'"{peer["name"]}"')
    flash(f'"{peer["name"]}" {"ativado" if new_state else "desativado"}.')
    return redirect(url_for('dashboard'))


@app.route('/peer/<int:peer_id>/delete', methods=['POST'])
@login_required
def delete_peer(peer_id):
    iface = detect_interface()
    conn = get_db()
    peer = dict(conn.execute('SELECT * FROM peers WHERE id=?', (peer_id,)).fetchone())
    conn.execute('DELETE FROM peers WHERE id=?', (peer_id,))
    conn.commit()
    conn.close()
    wg_remove_peer(iface, peer['public_key'])
    log_action('eliminar_peer', f'"{peer["name"]}" ({peer["ip_address"]})')
    flash(f'"{peer["name"]}" eliminado.')
    return redirect(url_for('dashboard'))


@app.route('/peer/<int:peer_id>/rename', methods=['POST'])
@login_required
def rename_peer(peer_id):
    name = request.form.get('name', '').strip()
    if not name:
        flash('Nome não pode ser vazio.')
        return redirect(url_for('dashboard'))
    expires_at = request.form.get('expires_at', '').strip()
    full_tunnel = 1 if request.form.get('full_tunnel', '1') == '1' else 0
    iface = detect_interface()
    conn = get_db()
    try:
        peer = conn.execute('SELECT public_key FROM peers WHERE id=?', (peer_id,)).fetchone()
        conn.execute('UPDATE peers SET name=?, expires_at=?, full_tunnel=? WHERE id=?',
                     (name, expires_at or None, full_tunnel, peer_id))
        conn.commit()
        if peer:
            wg_rename_peer(iface, peer['public_key'], name)
        log_action('editar_peer', f'"{name}"')
    except sqlite3.IntegrityError:
        flash(f'Já existe um peer com o nome "{name}".')
    finally:
        conn.close()
    return redirect(url_for('dashboard'))


@app.route('/import', methods=['POST'])
@login_required
def import_peers():
    iface = detect_interface()
    count, err = import_peers_from_conf(iface)
    if err:
        flash(f'Erro ao importar: {err}')
    elif count == 0:
        flash('Nenhum peer novo para importar (já existem todos ou nenhum encontrado).')
    else:
        log_action('sincronizar', f'{count} peer(s) importados do Mikrotik')
        flash(f'{count} peer(s) importado(s) do Mikrotik.')
    return redirect(url_for('dashboard'))


@app.route('/export')
@login_required
def export_peers():
    import zipfile
    iface = detect_interface()
    conn = get_db()
    peers = conn.execute('SELECT * FROM peers WHERE private_key != ""').fetchall()
    conn.close()
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, 'w', zipfile.ZIP_DEFLATED) as zf:
        for p in peers:
            config_text = build_client_config(dict(p), iface)
            zf.writestr(f"{p['name'].replace(' ', '_')}.conf", config_text)
    buf.seek(0)
    log_action('exportar', f'{len(peers)} peer(s)')
    filename = f"wg-peers-backup-{datetime.now().strftime('%Y%m%d')}.zip"
    return send_file(buf, as_attachment=True, download_name=filename, mimetype='application/zip')


@app.route('/peer/<int:peer_id>/qr')
@login_required
def peer_qr(peer_id):
    iface = detect_interface()
    conn = get_db()
    peer = conn.execute('SELECT * FROM peers WHERE id=?', (peer_id,)).fetchone()
    conn.close()
    if not peer:
        abort(404)
    peer = dict(peer)
    if not peer['private_key']:
        flash('Este peer foi importado — chave privada não disponível no servidor. Usa a config original do dispositivo.')
        return redirect(url_for('dashboard'))
    config_text = build_client_config(peer, iface)
    img = qrcode.make(config_text)
    buf = io.BytesIO()
    img.save(buf, format='PNG')
    buf.seek(0)
    b64 = base64.b64encode(buf.read()).decode()
    return render_template('qr.html', peer=peer, qr_b64=b64,
                           config_text=config_text)


@app.route('/peer/<int:peer_id>/qr/download')
@login_required
def download_qr(peer_id):
    iface = detect_interface()
    conn = get_db()
    peer = conn.execute('SELECT * FROM peers WHERE id=?', (peer_id,)).fetchone()
    conn.close()
    if not peer:
        abort(404)
    peer = dict(peer)
    if not peer['private_key']:
        flash('Peer importado — chave privada não disponível.')
        return redirect(url_for('dashboard'))
    config_text = build_client_config(peer, iface)
    img = qrcode.make(config_text)
    buf = io.BytesIO()
    img.save(buf, format='PNG')
    buf.seek(0)
    filename = f"{peer['name'].replace(' ', '_')}_qr.png"
    return send_file(buf, as_attachment=True, download_name=filename, mimetype='image/png')


@app.route('/peer/<int:peer_id>/download')
@login_required
def download_config(peer_id):
    iface = detect_interface()
    conn = get_db()
    peer = conn.execute('SELECT * FROM peers WHERE id=?', (peer_id,)).fetchone()
    conn.close()
    if not peer:
        abort(404)
    peer = dict(peer)
    if not peer['private_key']:
        flash('Peer importado — chave privada não disponível.')
        return redirect(url_for('dashboard'))
    config_text = build_client_config(peer, iface)
    buf = io.BytesIO(config_text.encode())
    filename = f"{peer['name'].replace(' ', '_')}.conf"
    return send_file(buf, as_attachment=True, download_name=filename, mimetype='text/plain')


@app.route('/homelab')
@login_required
def homelab_page():
    return render_template('homelab.html')


@app.route('/help')
@login_required
def help_page():
    iface = detect_interface()
    server = parse_server_config(iface)
    return render_template('help.html', public_ip=PUBLIC_IP,
                           wg_port=server['listen_port'])


# ---------------------------------------------------------------------------
# Administradores
# ---------------------------------------------------------------------------

@app.route('/admins')
@login_required
def admins_page():
    conn = get_db()
    admins = conn.execute('SELECT id, username FROM admin ORDER BY username').fetchall()
    conn.close()
    return render_template('admins.html', admins=admins)


@app.route('/admins/add', methods=['POST'])
@login_required
def admins_add():
    username = request.form.get('username', '').strip()
    password = request.form.get('password', '')
    if not username or not password:
        flash('Utilizador e password são obrigatórios.')
        return redirect(url_for('admins_page'))
    conn = get_db()
    try:
        conn.execute('INSERT INTO admin (username, password_hash) VALUES (?, ?)',
                     (username, generate_password_hash(password)))
        conn.commit()
        log_action('criar_admin', f'"{username}"')
        flash(f'Administrador "{username}" criado.')
    except sqlite3.IntegrityError:
        flash(f'Já existe um administrador "{username}".')
    finally:
        conn.close()
    return redirect(url_for('admins_page'))


@app.route('/admins/<int:admin_id>/delete', methods=['POST'])
@login_required
def admins_delete(admin_id):
    conn = get_db()
    total = conn.execute('SELECT COUNT(*) FROM admin').fetchone()[0]
    target = conn.execute('SELECT username FROM admin WHERE id=?', (admin_id,)).fetchone()
    if not target:
        conn.close()
        abort(404)
    if total <= 1:
        conn.close()
        flash('Não podes eliminar o último administrador.')
        return redirect(url_for('admins_page'))
    if target['username'] == session.get('user'):
        conn.close()
        flash('Não podes eliminar a tua própria conta enquanto tens sessão iniciada.')
        return redirect(url_for('admins_page'))
    conn.execute('DELETE FROM admin WHERE id=?', (admin_id,))
    conn.commit()
    conn.close()
    log_action('eliminar_admin', f'"{target["username"]}"')
    flash(f'Administrador "{target["username"]}" eliminado.')
    return redirect(url_for('admins_page'))


# ---------------------------------------------------------------------------
# Auditoria
# ---------------------------------------------------------------------------

@app.route('/audit')
@login_required
def audit_page():
    conn = get_db()
    entries = conn.execute('SELECT * FROM audit_log ORDER BY id DESC LIMIT 300').fetchall()
    conn.close()
    return render_template('audit.html', entries=entries)


# ---------------------------------------------------------------------------
# System Monitor
# ---------------------------------------------------------------------------

_cpu_last = {'total': 0, 'idle': 0}


def _read_cpu_fields():
    with open('/proc/stat') as f:
        fields = list(map(int, f.readline().split()[1:]))
    idle = fields[3] + (fields[4] if len(fields) > 4 else 0)
    return sum(fields), idle


def get_cpu_pct():
    total, idle = _read_cpu_fields()
    diff_total = total - _cpu_last['total']
    diff_idle  = idle  - _cpu_last['idle']
    _cpu_last['total'] = total
    _cpu_last['idle']  = idle
    if diff_total <= 0:
        return 0.0
    return round((1 - diff_idle / diff_total) * 100, 1)


def get_sysinfo():
    d = {'cpu_pct': get_cpu_pct()}

    mem = {}
    with open('/proc/meminfo') as f:
        for line in f:
            if ':' in line:
                k, v = line.split(':', 1)
                mem[k.strip()] = int(v.split()[0])
    total_kb = mem.get('MemTotal', 0)
    avail_kb = mem.get('MemAvailable', 0)
    d['ram_total'] = total_kb * 1024
    d['ram_used']  = (total_kb - avail_kb) * 1024
    d['ram_pct']   = round((total_kb - avail_kb) / total_kb * 100, 1) if total_kb else 0

    st = os.statvfs('/')
    disk_total = st.f_blocks * st.f_frsize
    disk_free  = st.f_bavail * st.f_frsize
    d['disk_total'] = disk_total
    d['disk_used']  = disk_total - disk_free
    d['disk_pct']   = round((disk_total - disk_free) / disk_total * 100, 1) if disk_total else 0

    try:
        with open('/sys/class/thermal/thermal_zone0/temp') as f:
            d['temp'] = round(int(f.read().strip()) / 1000, 1)
    except Exception:
        d['temp'] = None

    try:
        with open('/proc/uptime') as f:
            d['uptime'] = int(float(f.read().split()[0]))
    except Exception:
        d['uptime'] = 0

    nets = {}
    try:
        with open('/proc/net/dev') as f:
            for line in f:
                parts = line.split()
                if len(parts) >= 10 and ':' in parts[0]:
                    iface = parts[0].rstrip(':')
                    nets[iface] = {'rx': int(parts[1]), 'tx': int(parts[9])}
    except Exception:
        pass
    d['net'] = nets

    return d


@app.route('/api/sysinfo')
@login_required
def api_sysinfo():
    return jsonify(get_sysinfo())


# ---------------------------------------------------------------------------
# Wake-on-LAN
# ---------------------------------------------------------------------------

_MAC_RE = re.compile(r'^([0-9A-Fa-f]{2}[:\-]){5}[0-9A-Fa-f]{2}$')


def send_magic_packet(mac_str):
    mac = mac_str.replace(':', '').replace('-', '').upper()
    if len(mac) != 12:
        raise ValueError('MAC inválido')
    mac_bytes = bytes.fromhex(mac)
    magic = b'\xff' * 6 + mac_bytes * 16
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        s.sendto(magic, ('255.255.255.255', 9))


@app.route('/wol')
@login_required
def wol_page():
    conn = get_db()
    machines = conn.execute('SELECT * FROM wol_machines ORDER BY name').fetchall()
    conn.close()
    return render_template('wol.html', machines=machines)


@app.route('/wol/add', methods=['POST'])
@login_required
def wol_add():
    name = request.form.get('name', '').strip()
    mac  = request.form.get('mac', '').strip()
    if not name or not _MAC_RE.match(mac):
        flash('Nome e MAC válido são obrigatórios (formato: AA:BB:CC:DD:EE:FF).')
        return redirect(url_for('wol_page'))
    conn = get_db()
    try:
        conn.execute('INSERT INTO wol_machines (name, mac) VALUES (?, ?)', (name, mac.upper()))
        conn.commit()
        log_action('wol_add', f'"{name}" ({mac.upper()})')
        flash(f'"{name}" adicionado.')
    except sqlite3.IntegrityError:
        flash(f'Já existe uma máquina com o MAC {mac}.')
    finally:
        conn.close()
    return redirect(url_for('wol_page'))


@app.route('/wol/send/<int:mid>', methods=['POST'])
@login_required
def wol_send(mid):
    conn = get_db()
    m = conn.execute('SELECT * FROM wol_machines WHERE id=?', (mid,)).fetchone()
    conn.close()
    if not m:
        abort(404)
    try:
        send_magic_packet(m['mac'])
        log_action('wol_send', f'"{m["name"]}" ({m["mac"]})')
        flash(f'Magic packet enviado para "{m["name"]}" ({m["mac"]}).')
    except Exception as exc:
        flash(f'Erro ao enviar: {exc}')
    return redirect(url_for('wol_page'))


@app.route('/wol/delete/<int:mid>', methods=['POST'])
@login_required
def wol_delete(mid):
    conn = get_db()
    m = conn.execute('SELECT name FROM wol_machines WHERE id=?', (mid,)).fetchone()
    if m:
        conn.execute('DELETE FROM wol_machines WHERE id=?', (mid,))
        conn.commit()
        log_action('wol_delete', f'"{m["name"]}"')
        flash(f'"{m["name"]}" removido.')
    conn.close()
    return redirect(url_for('wol_page'))


# ---------------------------------------------------------------------------
# Network Tools
# ---------------------------------------------------------------------------

_NET_TOOLS = {
    'ping':       lambda t, _: ['ping', '-c', '4', '-W', '2', t],
    'traceroute': lambda t, _: ['traceroute', '-n', '-m', '20', t],
    'dig':        lambda t, _: ['dig', '+noall', '+answer', t],
}

_TARGET_RE = re.compile(r'^[a-zA-Z0-9.\-]{1,253}$')


def _get_public_ip():
    import urllib.request
    with urllib.request.urlopen('https://api.ipify.org', timeout=6) as r:
        return r.read().decode().strip()


def tool_speedtest():
    yield 'A medir a velocidade da internet a partir deste servidor…'
    yield '(demora cerca de 30 segundos)'
    yield ''
    env = dict(os.environ, PYTHONUNBUFFERED='1')
    try:
        proc = subprocess.Popen(['speedtest-cli', '--simple', '--secure'],
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                text=True, env=env)
    except FileNotFoundError:
        yield "Comando 'speedtest-cli' não encontrado — instala com: sudo apt install speedtest-cli"
        return
    labels = {'Ping': 'Latência', 'Download': '↓ Download', 'Upload': '↑ Upload'}
    for line in proc.stdout:
        line = line.rstrip()
        key = line.split(':', 1)[0]
        if key in labels:
            line = f'{labels[key]:<12}{line.split(":", 1)[1].strip()}'
        yield line
    proc.wait()


def tool_devices():
    """Lista os dispositivos com lease DHCP no Mikrotik."""
    script = (
        ':foreach i in=[/ip dhcp-server lease find] do={'
        ':put ([/ip dhcp-server lease get $i address] . "|" . '
        '[/ip dhcp-server lease get $i mac-address] . "|" . '
        '[/ip dhcp-server lease get $i host-name] . "|" . '
        '[/ip dhcp-server lease get $i status] . "|" . '
        '[/ip dhcp-server lease get $i comment])'
        '}\n'
    )
    try:
        out = mikrotik_run(script)
    except Exception as exc:
        yield f'Erro a ligar ao Mikrotik: {exc}'
        return
    rows = []
    for line in out.splitlines():
        parts = line.strip().split('|')
        if len(parts) < 5 or not parts[0]:
            continue
        ip, mac, host, status, comment = (p.strip() for p in parts[:5])
        try:
            key = ipaddress.ip_address(ip)
        except ValueError:
            continue
        rows.append((key, ip, mac, comment or host or '—', status))
    if not rows:
        yield 'Nenhum dispositivo encontrado no servidor DHCP do Mikrotik.'
        return
    rows.sort()
    online = sum(1 for r in rows if r[4] == 'bound')
    yield f'{len(rows)} dispositivos conhecidos, {online} ligados agora'
    yield ''
    yield f'{"ESTADO":<11}{"IP":<16}{"MAC":<19}NOME'
    for _, ip, mac, name, status in rows:
        st = '● ligado' if status == 'bound' else '○ offline'
        yield f'{st:<11}{ip:<16}{mac:<19}{name}'


def tool_router():
    """Mostra identidade, versão e recursos do Mikrotik."""
    try:
        out = mikrotik_run('/system identity print; /system resource print')
    except Exception as exc:
        yield f'Erro a ligar ao Mikrotik: {exc}'
        return
    for line in out.splitlines():
        if line.strip():
            yield line.rstrip()


def tool_whois(target):
    if not target:
        try:
            target = _get_public_ip()
        except Exception as exc:
            yield f'Não consegui obter o IP público: {exc}'
            return
        yield f'IP público deste servidor: {target}'
        yield ''
    try:
        out = subprocess.run(['whois', target], capture_output=True, text=True, timeout=20).stdout
    except FileNotFoundError:
        yield "Comando 'whois' não encontrado — instala com: sudo apt install whois"
        return
    except subprocess.TimeoutExpired:
        yield 'O servidor whois não respondeu a tempo.'
        return
    lines = [l.rstrip() for l in out.splitlines()
             if l.strip() and not l.lstrip().startswith(('%', '#', '>>>', 'NOTICE', 'TERMS'))]
    yield from (lines or ['Sem resultados.'])


# Ferramentas que não precisam de alvo
_NO_TARGET_TOOLS = {
    'speedtest': tool_speedtest,
    'devices':   tool_devices,
    'router':    tool_router,
}


@app.route('/network')
@login_required
def network_page():
    return render_template('network.html')


@app.route('/network/run')
@login_required
def network_run():
    tool = request.args.get('tool', '').strip()
    target = request.args.get('target', '').strip()
    port_arg = request.args.get('port', '').strip()

    def sse(lines):
        for line in lines:
            yield f'data: {line}\n\n'
        yield 'data: [FIM]\n\n'

    def err(msg):
        return Response(stream_with_context(sse([msg])),
                        mimetype='text/event-stream',
                        headers={'Cache-Control': 'no-cache', 'X-Accel-Buffering': 'no'})

    def stream(gen):
        return Response(stream_with_context(sse(gen)),
                        mimetype='text/event-stream',
                        headers={'Cache-Control': 'no-cache', 'X-Accel-Buffering': 'no'})

    if tool in _NO_TARGET_TOOLS:
        return stream(_NO_TARGET_TOOLS[tool]())

    if tool == 'whois' and not target:
        return stream(tool_whois(''))

    if not _TARGET_RE.match(target):
        return err('Alvo inválido.')

    if tool == 'whois':
        return stream(tool_whois(target))

    if tool == 'port':
        def port_check():
            try:
                p = int(port_arg)
                if not (1 <= p <= 65535):
                    raise ValueError
            except (ValueError, TypeError):
                yield 'Porta inválida (1–65535).'
                return
            try:
                with socket.create_connection((target, p), timeout=3):
                    yield f'Porta {p} em {target}: ABERTA'
            except ConnectionRefusedError:
                yield f'Porta {p} em {target}: FECHADA (connection refused)'
            except OSError as exc:
                yield f'Porta {p} em {target}: inacessível ({exc})'
        return Response(stream_with_context(sse(port_check())),
                        mimetype='text/event-stream',
                        headers={'Cache-Control': 'no-cache', 'X-Accel-Buffering': 'no'})

    if tool not in _NET_TOOLS:
        return err('Ferramenta inválida.')

    cmd = _NET_TOOLS[tool](target, port_arg)

    def run_cmd():
        try:
            proc = subprocess.Popen(cmd, stdout=subprocess.PIPE,
                                    stderr=subprocess.STDOUT, text=True)
            for line in proc.stdout:
                yield line.rstrip()
            proc.wait()
        except FileNotFoundError:
            yield f"Comando '{cmd[0]}' não encontrado — instala com: sudo apt install {cmd[0]}"
        except Exception as exc:
            yield f'Erro: {exc}'

    return Response(stream_with_context(sse(run_cmd())),
                    mimetype='text/event-stream',
                    headers={'Cache-Control': 'no-cache', 'X-Accel-Buffering': 'no'})


@app.route('/network/reboot-router', methods=['POST'])
@login_required
def reboot_router():
    try:
        mikrotik_run(':put ok\n')  # confirma que o router responde antes
    except Exception as exc:
        return jsonify(ok=False, error=f'Erro a ligar ao Mikrotik: {exc}'), 502
    mikrotik_run_confirm('/system reboot')
    log_action('reiniciar_router', f'Mikrotik {MIKROTIK_HOST} reiniciado pelo painel')
    return jsonify(ok=True)


# ---------------------------------------------------------------------------
# Backups do MikroTik
# ---------------------------------------------------------------------------

BACKUP_DIR = os.environ.get('BACKUP_DIR', os.path.join(os.path.dirname(os.path.abspath(__file__)), 'backups'))
BACKUP_INTERVAL_DAYS = int(os.environ.get('BACKUP_INTERVAL_DAYS', '7'))


def run_auto_backup():
    """Backup automático: binário no router + export em texto no Pi."""
    router_name = mkcfg.create_router_backup(mikrotik_run, auto=True)
    export_name = mkcfg.create_export(mikrotik_run, BACKUP_DIR, auto=True)
    conn = get_db()
    conn.execute('INSERT INTO audit_log (ts, admin, action, details) VALUES (?, ?, ?, ?)',
                 (datetime.now().isoformat(timespec='seconds'), 'sistema', 'backup_auto',
                  f'{router_name.split("/")[-1]} + {export_name}'))
    conn.commit()
    conn.close()


# ---------------------------------------------------------------------------
# Segurança: histórico das tentativas (o router só guarda as últimas 1500)
# ---------------------------------------------------------------------------

SEC_KEEP_DAYS = 30
SEC_COLLECT_INTERVAL = 300
_sec_lock = threading.Lock()


_sec_last_collect = 0.0


def sec_collect():
    """Copia as tentativas e os logins do router para a base de dados.
    Avisa por Telegram (se configurado) de logins falhados novos."""
    global _sec_last_collect
    with _sec_lock:
        _sec_last_collect = time.time()
        ev = mkcfg.get_security_events(mikrotik_run)['events']
        logins = mkcfg.get_exposure_logins(mikrotik_run)
        conn = get_db()
        conn.executemany(
            'INSERT OR IGNORE INTO sec_events (ts, src, sport, dst, dport, proto, target) '
            'VALUES (?, ?, ?, ?, ?, ?, ?)',
            [(e['time'], e['src'], e['sport'], e['dst'], e['dport'], e['proto'], e['target'])
             for e in ev])
        new_fails = []
        for l in logins:
            cur = conn.execute('INSERT OR IGNORE INTO sec_logins (ts, user, ip, via, ok) '
                               'VALUES (?, ?, ?, ?, ?)',
                               (l['time'], l['user'], l['ip'], l['via'], int(l['ok'])))
            if cur.rowcount and not l['ok']:
                new_fails.append(l)
        _track_devices(conn)
        cutoff = (datetime.now() - timedelta(days=SEC_KEEP_DAYS)).strftime('%Y-%m-%d')
        conn.execute('DELETE FROM sec_events WHERE ts < ?', (cutoff,))
        conn.execute('DELETE FROM sec_logins WHERE ts < ?', (cutoff,))
        conn.commit()
        conn.close()
    if new_fails:
        lines = [f'• {l["user"]} de {l["ip"]} via {l["via"]} ({l["time"]})' for l in new_fails[:10]]
        send_telegram('⚠️ MikroTik: login falhado\n' + '\n'.join(lines))


def _sec_noise_sql(hide_noise):
    if not hide_noise:
        return '', []
    ports = sorted(mkcfg.NOISE_PORTS)
    protos = sorted(mkcfg.NOISE_PROTOS)
    sql = (f' AND dport NOT IN ({",".join("?" * len(ports))})'
           f' AND proto NOT IN ({",".join("?" * len(protos))})')
    return sql, [str(p) for p in ports] + protos


def sec_history(days, hide_noise):
    since = (datetime.now() - timedelta(days=days - 1)).strftime('%Y-%m-%d')
    noise, args = _sec_noise_sql(hide_noise)
    where = f'WHERE ts >= ?{noise}'
    a = [since] + args
    conn = get_db()
    q = lambda sql: [dict(r) for r in conn.execute(sql, a)]
    daily_rows = {r['day']: r for r in q(
        f'SELECT substr(ts,1,10) AS day, COUNT(*) AS n, COUNT(DISTINCT src) AS ips '
        f'FROM sec_events {where} GROUP BY day')}
    by_ip = q(f'SELECT src AS ip, COUNT(*) AS count, MIN(ts) AS first, MAX(ts) AS last, '
              f'GROUP_CONCAT(DISTINCT dport) AS ports FROM sec_events {where} '
              f'GROUP BY src ORDER BY count DESC LIMIT 30')
    for r in by_ip:
        r['ports'] = sorted({int(x) for x in (r['ports'] or '').split(',') if x.isdigit()})
    by_port = q(f'SELECT proto, dport AS port, COUNT(*) AS count, COUNT(DISTINCT src) AS ips '
                f'FROM sec_events {where} GROUP BY proto, dport ORDER BY count DESC LIMIT 15')
    for r in by_port:
        r['service'] = mkcfg.port_label(r['port'])
    events = q(f'SELECT ts AS time, src, sport, dst, dport, proto, target FROM sec_events '
               f'{where} ORDER BY ts DESC LIMIT 300')
    for e in events:
        e['service'] = mkcfg.port_label(e['dport'])
    total = conn.execute(f'SELECT COUNT(*), COUNT(DISTINCT src), MIN(ts), MAX(ts) '
                         f'FROM sec_events {where}', a).fetchone()
    day_ago = (datetime.now() - timedelta(days=1)).strftime('%Y-%m-%d %H:%M:%S')
    by_port_all = [dict(r) for r in conn.execute(
        'SELECT dport AS port, COUNT(*) AS count FROM sec_events WHERE ts >= ? GROUP BY dport',
        (day_ago,))]
    fails = [dict(r) for r in conn.execute(
        'SELECT * FROM sec_logins WHERE ok=0 AND ts >= ? ORDER BY ts DESC LIMIT 20', (since,))]
    conn.close()
    daily = []
    for i in range(days):
        d = (datetime.now() - timedelta(days=days - 1 - i)).strftime('%Y-%m-%d')
        r = daily_rows.get(d, {})
        daily.append({'day': d, 'n': r.get('n', 0), 'ips': r.get('ips', 0)})
    peak = max((d['n'] for d in daily), default=0)
    return {'events': events, 'by_ip': by_ip, 'by_port': by_port, 'daily': daily,
            'peak': peak, 'total': total[0], 'total_ips': total[1],
            'first': total[2] or '', 'last': total[3] or '', 'fails': fails,
            'by_port_all': by_port_all}


# Quem é o dono de um IP: DNS inverso + registo RDAP (rdap.org), em cache 30 dias.
IP_INFO_DAYS = 30
_ip_pool = None
_ip_pending = set()
_ip_pending_lock = threading.Lock()


def _rdap_org(d):
    """Nome da organização dona do bloco: o 'registrant' se existir; ignora
    contactos genéricos (Admin, Abuse, mantenedores *-MNT)."""
    best = ''
    for e in d.get('entities', []):
        roles = set(e.get('roles') or [])
        fn = ''
        for f in (e.get('vcardArray') or [None, []])[1]:
            if f[0] == 'fn':
                fn = str(f[3]).strip()
        if not fn or fn.lower() in ('admin', 'abuse', 'noc', 'tech') or fn.upper().endswith('-MNT'):
            continue
        if roles & {'registrant', 'owner'}:
            return fn
        if not best and not roles <= {'abuse', 'technical', 'administrative', 'noc'}:
            best = fn
    for r in d.get('remarks') or []:
        if (r.get('title') or '').lower() == 'description' and r.get('description'):
            return best or str(r['description'][0])
    return best or d.get('name') or ''


def _rdap_lookup(ip):
    import json
    import urllib.error
    import urllib.request
    ptr = org = country = ''
    try:
        ptr = socket.gethostbyaddr(ip)[0]
    except Exception:
        pass
    ok = False
    for attempt in range(3):
        try:
            req = urllib.request.Request(f'https://rdap.org/ip/{ip}',
                                         headers={'Accept': 'application/rdap+json',
                                                  'User-Agent': 'wg-manager'})
            with urllib.request.urlopen(req, timeout=8) as r:
                d = json.load(r)
            country = d.get('country') or ''
            org = _rdap_org(d)
            ok = True
            break
        except urllib.error.HTTPError as exc:
            if exc.code != 429:
                break
            time.sleep(2 * (attempt + 1))
        except Exception:
            break
    # Se falhou, guarda na mesma mas como "velho" para se tentar outra vez amanhã.
    age = timedelta(0) if ok else timedelta(days=IP_INFO_DAYS - 1)
    conn = get_db()
    conn.execute('INSERT OR REPLACE INTO ip_info (ip, ptr, org, country, ts) VALUES (?, ?, ?, ?, ?)',
                 (ip, ptr[:200], org[:120], country[:4],
                  (datetime.now() - age).isoformat(timespec='seconds')))
    conn.commit()
    conn.close()
    with _ip_pending_lock:
        _ip_pending.discard(ip)


def ip_info(ips, wait=5.0):
    """Devolve {ip: {ptr, org, country}} do cache; os que faltam são procurados em
    paralelo (espera até `wait` s; os mais lentos ficam para a próxima visita)."""
    global _ip_pool
    from concurrent.futures import ThreadPoolExecutor, wait as fwait
    ips = sorted({i for i in ips if i})
    if not ips:
        return {}
    cutoff = (datetime.now() - timedelta(days=IP_INFO_DAYS)).isoformat()
    conn = get_db()
    rows = conn.execute(f'SELECT * FROM ip_info WHERE ip IN ({",".join("?" * len(ips))})', ips).fetchall()
    conn.close()
    known = {r['ip']: dict(r) for r in rows if r['ts'] >= cutoff}
    missing = [i for i in ips if i not in known]
    if missing:
        if _ip_pool is None:
            _ip_pool = ThreadPoolExecutor(max_workers=3, thread_name_prefix='ipinfo')
        futs = []
        with _ip_pending_lock:
            for i in missing:
                if i not in _ip_pending:
                    _ip_pending.add(i)
                    futs.append(_ip_pool.submit(_rdap_lookup, i))
        if futs:
            fwait(futs, timeout=wait)
        conn = get_db()
        rows = conn.execute(f'SELECT * FROM ip_info WHERE ip IN ({",".join("?" * len(missing))})',
                            missing).fetchall()
        conn.close()
        known.update({r['ip']: dict(r) for r in rows})
    return known


def _describe_outbound(outbound):
    ips = [t['ip'] for d in outbound for t in d['top']]
    info = ip_info(ips, wait=1.0)
    for d in outbound:
        china = set()
        for t in d['top']:
            i = info.get(t['ip'], {})
            t.update(mkcfg.describe_dest(t['name'], i.get('ptr', ''), i.get('org', ''),
                                         i.get('country', ''), t['ports']))
            if t['ip'] == PUBLIC_IP:
                t['service'] = 'A própria casa (VPN/serviços do Pi pelo IP público)'
                t['china'] = False
            t['ptr'] = i.get('ptr', '')
            t['pending'] = t['ip'] not in info
            if t['china']:
                china.add(t['service'] or t['who'])
        if china:
            d['flags'].append(('warn' if d['level'] == 0 else 'info',
                               'Envia dados para servidores de empresas chinesas: ' + ', '.join(sorted(china))))
            d['level'] = max(d['level'], 1)
        d['random'] = mkcfg.mac_is_random(d['mac'])
        # resumo: para que serviços vai o tráfego deste aparelho
        services = []
        for t in d['top']:
            label = t['service'] or t['who'] or t['name'] or t['ip']
            if label not in services:
                services.append(label)
        d['summary'] = services[:5]
    vendors = mac_vendors([d['mac'] for d in outbound])
    for d in outbound:
        v = vendors.get(d['mac'], {})
        d['vendor'] = _short_company(v.get('company', ''))
        d['vendor_country'] = v.get('country', '')
        if d['random']:
            d['vendor'] = 'MAC aleatório (telemóvel/tablet com privacidade de Wi-Fi)'
        d['label'] = d['name'] or (f'{d["ip"]} ({d["vendor"]})' if d['vendor'] and not d['random'] else d['ip'])
    outbound.sort(key=lambda x: (-x['level'], -(x['up'] + x['down'])))
    return outbound


def _track_devices(conn):
    """Regista cada aparelho (por MAC) a primeira vez que aparece na rede. Na
    primeira recolha de sempre todos ficam como 'já existentes' (first_seen='')."""
    leases = mkcfg.get_dhcp(mikrotik_run)['leases']
    now = datetime.now().isoformat(timespec='seconds')
    baseline = conn.execute('SELECT COUNT(*) FROM devices_seen').fetchone()[0] == 0
    for l in leases:
        mac = (l.get('mac-address') or '').upper()
        if not mac or l.get('status') != 'bound':
            continue
        cur = conn.execute('UPDATE devices_seen SET last_seen=?, ip=?, name=? WHERE mac=?',
                           (now, l['address'], l['name'], mac))
        if not cur.rowcount:
            conn.execute('INSERT INTO devices_seen (mac, first_seen, last_seen, ip, name) '
                         'VALUES (?, ?, ?, ?, ?)', (mac, '' if baseline else now, now,
                                                    l['address'], l['name']))


def new_devices(days=7):
    since = (datetime.now() - timedelta(days=days)).isoformat()
    conn = get_db()
    rows = [dict(r) for r in conn.execute(
        "SELECT * FROM devices_seen WHERE first_seen != '' AND first_seen >= ? "
        "ORDER BY first_seen DESC", (since,))]
    conn.close()
    return rows


def mac_vendors(macs):
    """Fabricante da placa de rede pelos 6 primeiros dígitos do MAC (api.maclookup.app),
    em cache. Só o prefixo do fabricante sai do Pi, nunca o MAC completo."""
    import json
    import urllib.request
    ouis = {}
    for mac in macs:
        if mac and not mkcfg.mac_is_random(mac):
            ouis[mac] = mac.replace(':', '').upper()[:6]
    if not ouis:
        return {}
    conn = get_db()
    known = {r['oui']: dict(r) for r in conn.execute(
        f'SELECT * FROM mac_vendor WHERE oui IN ({",".join("?" * len(set(ouis.values())))})',
        list(set(ouis.values())))}
    for oui in sorted(set(ouis.values()) - set(known))[:8]:
        company = country = ''
        try:
            req = urllib.request.Request(f'https://api.maclookup.app/v2/macs/{oui}',
                                         headers={'User-Agent': 'wg-manager'})
            with urllib.request.urlopen(req, timeout=5) as r:
                d = json.load(r)
            company, country = d.get('company') or '', d.get('country') or ''
        except Exception:
            continue
        conn.execute('INSERT OR REPLACE INTO mac_vendor (oui, company, country, ts) VALUES (?, ?, ?, ?)',
                     (oui, company[:120], country[:4], datetime.now().isoformat(timespec='seconds')))
        known[oui] = {'company': company, 'country': country}
        time.sleep(0.3)
    conn.commit()
    conn.close()
    return {mac: known.get(oui, {}) for mac, oui in ouis.items()}


def _short_company(name):
    name = re.sub(r'(?i)[,.]?\s*(co\.?,?\s*ltd\.?|inc\.?|corporation|corp\.?|limited|ltd\.?|gmbh|s\.?a\.?|llc|technologies|technology|electronics)\b.*$', '', name or '')
    return name.strip(' ,.') or (name or '')


def _listening(port):
    """True se algum programa deste Pi está à escuta na porta TCP (lê /proc, sem root)."""
    hexport = f':{port:04X}'
    for path in ('/proc/net/tcp', '/proc/net/tcp6'):
        try:
            with open(path) as f:
                for line in f.readlines()[1:]:
                    parts = line.split()
                    if parts[1].endswith(hexport) and parts[3] == '0A':
                        return True
        except OSError:
            pass
    return False


def sec_dashboard(outbound, events, exposure, autoban, banned, sec):
    """Junta tudo num resumo: estado geral, achados por gravidade, gráficos."""
    findings = []   # (nível 0-3, título, detalhe, ação)

    def add(level, title, detail='', action='', devices=(), button=None):
        findings.append({'level': level, 'title': title, 'detail': detail, 'action': action,
                         'devices': list(devices), 'button': button})

    if events['fails']:
        f = events['fails'][0]
        add(3, f'{len(events["fails"])} login(s) falhado(s) no router',
            f'O último: utilizador "{f["user"]}" de {f["ip"]} ({f["ts"]}).',
            'Se não foste tu, muda as senhas do router já.')
    for d in outbound:
        if d['level'] >= 2:
            add(3, f'{d["label"]}: comportamento suspeito',
                '; '.join(t for k, t in d['flags'] if k == 'danger'),
                'Corta-lhe a internet e verifica o aparelho.')
    for f in exposure['upnp']:
        add(2, f'Porta {f["dst-port"]} aberta por UPnP para {f["to-addresses"]}',
            'Um aparelho de casa abriu esta porta à internet sozinho.',
            'Se não reconheces, desliga o UPnP.')
    if not sec['enabled']:
        add(2, 'O registo de tentativas está desligado', 'Assim não vês quem tenta entrar.', '',
            button=('sec_log_on', 'Ligar registo'))
    if not autoban['enabled']:
        add(1, 'O bloqueio automático de scanners está desligado',
            'Quem procura SSH/WinBox/ambiente remoto vindo da internet pode continuar a tentar. Ligado, '
            'esses IPs ficam bloqueados 1 dia e aparecem em "IPs bloqueados" com a etiqueta Automático.',
            'Recomendado.', button=('autoban_on', 'Ligar agora'))
    for d in outbound:
        china = [t for k, t in d['flags'] if 'empresas chinesas' in t]
        if china and d['level'] < 2:
            add(1, f'{d["label"]} envia dados para a China',
                china[0].split(': ', 1)[-1] + (f' — fabricante: {d["vendor"]}' if d.get('vendor') else ''),
                'Normal em câmaras/aparelhos baratos com app. Se só o usas em casa, podes cortar-lhe a internet.')
        for k, t in d['flags']:
            if t.startswith('Rastreio'):
                add(1, f'{d["label"]}: rastreio', t, 'Desliga nas definições de privacidade do aparelho.')
            if t.startswith('Envia muito mais'):
                add(2, f'{d["label"]} envia muito mais do que recebe', t, 'Vê com quem fala abaixo.')
    for n in new_devices():
        add(1, f'Aparelho novo na rede: {n["name"] or n["ip"]}',
            f'Apareceu pela primeira vez a {n["first_seen"][:16].replace("T", " ")} (MAC {n["mac"]}).',
            'Se não o reconheces, corta-lhe a internet em MikroTik → Controlo.',
            [n['ip']] if not n['name'] else [])
    unnamed = [d for d in outbound if not d['name'] and not d.get('random')]
    if unnamed:
        add(1, f'{len(unnamed)} aparelho(s) sem nome a falar com a internet',
            ', '.join(f'{d["ip"]}' + (f' ({", ".join(x for x in (d.get("vendor"), d.get("os")) if x)})'
                                       if d.get('vendor') or d.get('os') else '') for d in unnamed),
            'Quando souberes o que são, dá-lhes um nome (fica guardado no router).',
            [d['ip'] for d in unnamed])
    nolease = [d for d in outbound if d.get('no_lease') and d['name'] != 'Este Pi (servidor)']
    if nolease:
        add(0, f'{len(nolease)} aparelho(s) com IP fixo, fora do DHCP',
            ', '.join(d['ip'] for d in nolease), 'Não é problema; só não aparecem na lista do DHCP.')
    torrent = sum(p['count'] for p in events['by_port_all'] if str(p['port']) in ('51413',))
    if _listening(51413):
        add(2, 'O Transmission voltou à porta 51413',
            f'O Pi está a escutar na 51413, mas o router só abre a 63294 ({torrent} tentativas bloqueadas em 24 h). '
            'Os torrents ficam sem ligações de entrada.',
            'Pôr peer-port = 63294 nas definições do Transmission (stop, editar, start).')
    elif torrent > 200:
        add(0, f'{torrent} tentativas na porta 51413 nas últimas 24 h',
            'Outros clientes de BitTorrent ainda têm a porta antiga do teu Transmission; o Pi já não a usa.',
            'Nada a fazer: vai diminuindo sozinho.')
    dns = [d['label'] for d in outbound if d['dns'] and d['name'] != 'Este Pi (servidor)']
    if dns:
        add(0, 'Aparelhos que usam DNS próprio', ', '.join(dns),
            'Normal em Android/TVs; só significa que o router não vê os nomes que procuram.')
    findings.sort(key=lambda f: -f['level'])
    worst = max((f['level'] for f in findings), default=0)
    status = {3: ('danger', '🔴 Há coisas que precisam de atenção já'),
              2: ('warn', '🟠 Nada grave, mas há coisas a rever'),
              1: ('ok', '🟢 Tudo bem — algumas sugestões'),
              0: ('ok', '🟢 Tudo bem')}[worst]

    # Gráficos: para onde vai o tráfego (sem o Pi, que domina com torrents) e quem envia mais.
    by_company = {}
    for d in outbound:
        if d['name'] == 'Este Pi (servidor)':
            continue
        for t in d['top']:
            key = t['service'] or _short_company(t['who'].split(' · ')[0]) or 'Desconhecido'
            key = re.sub(r'\s*\(.*\)$', '', key)
            by_company[key] = by_company.get(key, 0) + t['up'] + t['down']
    total = sum(by_company.values()) or 1
    top = sorted(by_company.items(), key=lambda x: -x[1])
    slices, acc = [], 0.0
    colors = ['#6366f1', '#22c55e', '#f59e0b', '#ef4444', '#06b6d4', '#a855f7', '#64748b']
    rest = sum(v for _, v in top[6:])
    for i, (k, v) in enumerate(top[:6] + ([('Outros', rest)] if rest else [])):
        pct = v / total * 100
        slices.append({'label': k, 'bytes': v, 'pct': pct, 'color': colors[i % len(colors)],
                       'start': acc, 'end': acc + pct})
        acc += pct
    senders = sorted((d for d in outbound if d['name'] != 'Este Pi (servidor)'),
                     key=lambda d: -d['up'])[:8]
    max_up = max((d['up'] for d in senders), default=0) or 1
    return {'findings': findings, 'status': status, 'slices': slices, 'traffic_total': total,
            'senders': [{'label': d['label'], 'up': d['up'], 'down': d['down'],
                         'pct': d['up'] / max_up * 100, 'level': d['level']} for d in senders],
            'devices': len(outbound), 'blocked': len(banned)}


SEC_VIEWS = ('resumo', 'aparelhos', 'entradas', 'protecao', 'router')


_outbound_cache = {'t': 0.0, 'data': None}
OUTBOUND_TTL = 60


def _outbound_cached(force=False):
    """As ligações ativas demoram ~4 s a ler do router; guardam-se 1 minuto para
    mudar entre Resumo e Aparelhos ser imediato. Devolve uma cópia (o resto da
    página acrescenta-lhe coisas)."""
    import copy
    if force or not _outbound_cache['data'] or time.time() - _outbound_cache['t'] > OUTBOUND_TTL:
        _outbound_cache['data'] = _describe_outbound(
            mkcfg.get_outbound(mikrotik_run, LAN_NETWORK, _gateway(), _pi_ip()))
        _outbound_cache['t'] = time.time()
    return copy.deepcopy(_outbound_cache['data'])


def _db_logins():
    """Logins guardados no Pi (o log do router perde-os depressa), mais recentes primeiro."""
    conn = get_db()
    rows = [{'time': r['ts'], 'user': r['user'], 'ip': r['ip'], 'via': r['via'], 'ok': bool(r['ok'])}
            for r in conn.execute('SELECT * FROM sec_logins ORDER BY ts DESC LIMIT 30')]
    conn.close()
    return rows


def sec_collect_loop():
    time.sleep(90)
    while True:
        try:
            sec_collect()
        except Exception as exc:
            print(f'[segurança] recolha falhou: {exc}', flush=True)
        time.sleep(SEC_COLLECT_INTERVAL)


def auto_backup_loop():
    """Verifica de hora a hora se já passou o intervalo desde o último backup automático."""
    time.sleep(60)  # deixa o painel arrancar primeiro
    while True:
        try:
            last = mkcfg.last_auto_time(BACKUP_DIR)
            if last is None or datetime.now() - last >= timedelta(days=BACKUP_INTERVAL_DAYS):
                run_auto_backup()
        except Exception as exc:
            print(f'[backup automático] falhou: {exc}', flush=True)
        time.sleep(3600)


@app.route('/backups')
@login_required
def backups_page():
    router_backups, error = [], None
    try:
        router_backups = mkcfg.list_router_backups(mikrotik_run)
    except Exception as exc:
        error = f'Não consegui ligar ao MikroTik: {exc}'
    last = mkcfg.last_auto_time(BACKUP_DIR)
    next_auto = last + timedelta(days=BACKUP_INTERVAL_DAYS) if last else None
    return render_template('backups.html', router_backups=router_backups,
                           exports=mkcfg.list_exports(BACKUP_DIR), error=error,
                           last_auto=last, next_auto=next_auto,
                           interval=BACKUP_INTERVAL_DAYS)


@app.route('/backups/create', methods=['POST'])
@login_required
def backups_create():
    try:
        router_name = mkcfg.create_router_backup(mikrotik_run)
        export_name = mkcfg.create_export(mikrotik_run, BACKUP_DIR)
    except mkcfg.RouterError as exc:
        flash(str(exc))
    except Exception as exc:
        flash(f'Erro a fazer o backup: {exc}')
    else:
        log_action('backup', f'{router_name.split("/")[-1]} + {export_name}')
        flash('Backup feito: completo no router e export em texto no Pi.')
    return redirect(url_for('backups_page'))


@app.route('/backups/router/download')
@login_required
def backups_router_download():
    name = request.args.get('name', '')
    try:
        mkcfg.check_backup_name(name)
        data = router_sftp_read(name)
    except mkcfg.RouterError as exc:
        flash(str(exc))
        return redirect(url_for('backups_page'))
    except Exception as exc:
        flash(f'Não consegui descarregar o backup: {exc}')
        return redirect(url_for('backups_page'))
    return send_file(io.BytesIO(data), as_attachment=True,
                     download_name=name.split('/')[-1], mimetype='application/octet-stream')


@app.route('/backups/router/delete', methods=['POST'])
@login_required
def backups_router_delete():
    name = request.form.get('name', '')
    try:
        mkcfg.delete_router_backup(mikrotik_run, name)
    except Exception as exc:
        flash(str(exc))
    else:
        log_action('backup_apagar', name.split('/')[-1])
        flash(f'Backup {name.split("/")[-1]} apagado do router.')
    return redirect(url_for('backups_page'))


@app.route('/backups/router/restore', methods=['POST'])
@login_required
def backups_router_restore():
    name = request.form.get('name', '')
    try:
        cmd = mkcfg.restore_command(mikrotik_run, name)
    except Exception as exc:
        flash(str(exc))
        return redirect(url_for('backups_page'))
    log_action('backup_restaurar', f'{name.split("/")[-1]} — o router vai reiniciar')
    mikrotik_run_confirm(cmd)
    flash(f'A restaurar {name.split("/")[-1]}. O MikroTik está a reiniciar — '
          'a internet e a VPN voltam dentro de 1–2 minutos.')
    return redirect(url_for('backups_page'))


@app.route('/backups/export/<name>')
@login_required
def backups_export_view(name):
    try:
        path = mkcfg.export_path(BACKUP_DIR, name)
    except mkcfg.RouterError:
        abort(404)
    if not os.path.isfile(path):
        abort(404)
    return send_file(path, mimetype='text/plain; charset=utf-8',
                     as_attachment=request.args.get('download') == '1', download_name=name)


@app.route('/backups/export/<name>/delete', methods=['POST'])
@login_required
def backups_export_delete(name):
    try:
        path = mkcfg.export_path(BACKUP_DIR, name)
    except mkcfg.RouterError:
        abort(404)
    if os.path.isfile(path):
        os.remove(path)
        log_action('backup_apagar', name)
        flash(f'Export {name} apagado.')
    return redirect(url_for('backups_page'))


# ---------------------------------------------------------------------------
# Configuração do MikroTik
# ---------------------------------------------------------------------------

MK_TABS = [('sistema', 'Sistema'), ('rede', 'Rede e DHCP'), ('portas', 'Portas'),
           ('firewall', 'Firewall'), ('controlo', 'Controlo'), ('seguranca', 'Segurança')]
PRE_BACKUP_INTERVAL = 600  # no máximo um backup "antes de alteração" a cada 10 min
_last_pre_backup = 0.0


def _timezones():
    import zoneinfo
    return sorted(z for z in zoneinfo.available_timezones() if '/' in z and not z.startswith(('Etc/', 'SystemV/')))


def _backup_before_change():
    global _last_pre_backup
    if time.time() - _last_pre_backup < PRE_BACKUP_INTERVAL:
        return
    mkcfg.create_router_backup(mikrotik_run, pre=True)
    _last_pre_backup = time.time()


def _gateway():
    net = mkcfg.get_dhcp(mikrotik_run)['network']
    return net.get('gateway', '')


def _pi_ip():
    """IP deste Pi na rede de casa (o que o router vê)."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.connect((MIKROTIK_HOST, 9))
        return s.getsockname()[0]


def _ufw_spec(port, proto):
    """'6000-6010' + 'tcp' -> '6000:6010/tcp'. O ufw só aceita intervalos com protocolo."""
    port = port.replace('-', ':')
    if proto in ('tcp', 'udp'):
        return f'{port}/{proto}'
    return None if ':' in port else port


def _ufw(verb, port, proto, ip, name=''):
    """Abre/fecha a porta na firewall do Pi quando o redirecionamento aponta
    para ele — senão o router encaminha mas o ufw deita os pacotes fora.
    Devolve uma nota para a mensagem, ou '' se não se aplica."""
    if not port or ip != _pi_ip():
        return ''
    spec = _ufw_spec(port, proto)
    if not spec:
        return ''
    if verb == 'allow':
        cmd = ['ufw', 'allow', spec, 'comment', f'wg-manager: {name}'[:60]]
    else:
        cmd = ['ufw', 'delete', 'allow', spec]
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=15)
    except (FileNotFoundError, subprocess.TimeoutExpired):
        return ''
    if out.returncode != 0:
        return f' (ufw: {(out.stdout + out.stderr).strip()[:120]})'
    return f' Porta {spec} {"aberta" if verb == "allow" else "fechada"} também no ufw do Pi.'


def _internet_port_open(port):
    """Pergunta a um serviço externo (o mesmo que o Transmission usa) se a
    porta TCP está acessível a partir da internet. True/False."""
    import urllib.request
    with urllib.request.urlopen(f'https://portcheck.transmissionbt.com/{int(port)}', timeout=15) as r:
        return r.read().decode().strip() == '1'


def _mk_action(action, f):
    """Executa uma alteração. Devolve (mensagem, detalhe para a auditoria)."""
    run, lan = mikrotik_run, LAN_NETWORK
    if action == 'identity':
        mkcfg.set_identity(run, f.get('name'))
        return 'Nome do router alterado.', f.get('name')
    if action == 'timezone':
        mkcfg.set_timezone(run, f.get('timezone'), set(_timezones()))
        return 'Fuso horário alterado.', f.get('timezone')
    if action == 'dns':
        servers = re.split(r'[\s,;]+', f.get('servers', ''))
        mkcfg.set_dns(run, servers)
        return 'Servidores DNS alterados.', ', '.join(x for x in servers if x)
    if action == 'lease_time':
        mkcfg.set_lease_time(run, f.get('server_id'), f.get('lease_time'))
        return 'Tempo de lease alterado.', f.get('lease_time')
    if action == 'pool':
        mkcfg.set_pool_range(run, f.get('pool_id'), f.get('start'), f.get('end'), lan, _gateway())
        return 'Intervalo do DHCP alterado.', f'{f.get("start")}-{f.get("end")}'
    if action == 'lease_update':
        mkcfg.update_lease(run, f.get('lease_id'), f.get('address'), f.get('comment'), lan, _gateway())
        return f'IP {f.get("address")} fixado para "{f.get("comment") or f.get("address")}".', \
            f'{f.get("comment")} -> {f.get("address")}'
    if action == 'lease_add':
        mkcfg.add_static_lease(run, f.get('mac'), f.get('address'), f.get('comment'), lan, _gateway())
        return f'IP {f.get("address")} reservado.', f'{f.get("mac")} -> {f.get("address")}'
    if action == 'lease_remove':
        mkcfg.remove_lease(run, f.get('lease_id'))
        return 'IP fixo removido — o dispositivo volta a receber um IP automático.', f.get('lease_id')
    if action == 'pf_add':
        mkcfg.add_port_forward(run, f.get('name'), f.get('protocol'), f.get('ext_port'),
                               f.get('ip'), f.get('int_port'), lan)
        int_port, ip = f.get('int_port') or f.get('ext_port'), f.get('ip', '').strip()
        note = ''.join(_ufw('allow', int_port.strip(), p, ip, f.get('name'))
                       for p in (['tcp', 'udp'] if f.get('protocol') == 'both' else [f.get('protocol')]))
        return f'Porta {f.get("ext_port")} redirecionada para {ip}.{note}', \
            f'{f.get("name")}: {f.get("protocol")} {f.get("ext_port")} -> {ip}:{int_port}'
    if action == 'pf_edit':
        old = mkcfg.update_port_forward(run, f.get('rule_id'), f.get('ext_port'), f.get('ip'),
                                        f.get('int_port'), lan)
        ext, ip = f.get('ext_port').strip(), f.get('ip').strip()
        int_port = (f.get('int_port') or ext).strip()
        old_int = old['to-ports'] or old['dst-port']
        note = ''
        if (old_int, old['to-addresses']) != (int_port, ip):
            note = _ufw('delete', old_int, old['protocol'], old['to-addresses']) + \
                _ufw('allow', int_port, old['protocol'], ip, old['comment'])
        return f'Redirecionamento alterado: porta {ext} -> {ip}:{int_port}.{note}', \
            f'{old["comment"]}: {old["dst-port"]} -> {old["to-addresses"]}:{old_int} passou a ' \
            f'{ext} -> {ip}:{int_port}'
    if action == 'pf_test':
        r = mkcfg.get_port_forward(run, f.get('rule_id'))
        port = (r['dst-port'] or '').split('-')[0]
        if not port:
            raise mkcfg.RouterError('Esta regra não tem porta externa definida.')
        if r['protocol'] == 'udp':
            raise mkcfg.RouterError('Só é possível testar portas TCP a partir da internet; '
                                    'para UDP confia no teste da própria aplicação.')
        if _internet_port_open(port):
            return f'✅ A porta {port} está ABERTA a partir da internet.', port
        hint = ''
        if mkcfg.get_wan(run)['private']:
            hint = ' Se a box da operadora não tiver o MikroTik em DMZ, a porta tem de ser redirecionada lá também.'
        return (f'❌ A porta {port} está FECHADA a partir da internet. Confirma que a aplicação '
                f'está ligada e a escutar nessa porta, e a firewall do dispositivo.{hint}'), port
    if action == 'pf_toggle':
        on = f.get('enable') == '1'
        mkcfg.set_port_forward_enabled(run, f.get('rule_id'), on)
        return ('Redirecionamento ativado.' if on else 'Redirecionamento desativado.'), f.get('rule_id')
    if action == 'pf_remove':
        old = mkcfg.get_port_forward(run, f.get('rule_id'))
        mkcfg.remove_port_forward(run, f.get('rule_id'))
        note = _ufw('delete', old['to-ports'] or old['dst-port'], old['protocol'], old['to-addresses'])
        return f'Redirecionamento removido.{note}', f'{old["comment"]} ({old["dst-port"]})'
    if action == 'fw_toggle':
        on = f.get('enable') == '1'
        mkcfg.set_filter_enabled(run, f.get('rule_id'), on)
        return ('Regra ativada.' if on else 'Regra desativada.'), f.get('rule_id')
    if action == 'sec_log_on':
        mkcfg.enable_security_logging(run)
        return ('Registo de tentativas ligado. A partir de agora, o que vier da internet e for '
                'bloqueado aparece aqui.'), ''
    if action == 'sec_log_off':
        mkcfg.disable_security_logging(run)
        return 'Registo de tentativas desligado (o bloqueio continua igual).', ''
    if action == 'ban':
        tmo = f.get('timeout', '')
        ip = mkcfg.ban_ip(run, f.get('ip'), f.get('note', ''), tmo)
        dur = mkcfg.BAN_TIMEOUTS.get(tmo, '').lower()
        return f'O IP {ip} fica bloqueado ({dur}): o router passa a ignorar tudo o que venha dele.', \
            f'{ip} ({dur})'
    if action == 'device_name':
        name = mkcfg.name_device(run, f.get('ip', '').strip(), f.get('mac', '').strip(),
                                 f.get('lease_id', '').strip(), f.get('name'), lan, _gateway())
        return f'O aparelho {f.get("ip")} passa a chamar-se "{name}".', f'{f.get("mac")} {f.get("ip")} -> {name}'
    if action == 'autoban_on':
        ports = mkcfg.enable_autoban(run)
        return (f'Bloqueio automático ligado: quem tentar as portas {ports} vindo da internet '
                f'fica bloqueado 1 dia.'), ports
    if action == 'autoban_off':
        mkcfg.disable_autoban(run)
        return 'Bloqueio automático desligado (os IPs já bloqueados ficam até expirar).', ''
    if action == 'upnp':
        on = f.get('enable') == '1'
        mkcfg.set_upnp(run, on)
        return ('UPnP ligado.' if on else 'UPnP desligado: os aparelhos de casa já não abrem portas sozinhos.'), \
            'on' if on else 'off'
    if action == 'unban':
        ip = mkcfg.unban_ip(run, f.get('ip'))
        return f'O IP {ip} foi desbloqueado.', ip
    if action == 'block':
        lease = mkcfg.block_device(run, f.get('lease_id'))
        return f'Internet cortada a {f.get("label") or lease["address"]}.', f'{lease["mac-address"]} {lease["address"]}'
    if action == 'unblock':
        lease = mkcfg.unblock_device(run, f.get('lease_id'))
        return f'Internet devolvida a {f.get("label") or lease["address"]}.', f'{lease["mac-address"]} {lease["address"]}'
    if action == 'schedule_set':
        days = f.getlist('days')
        mkcfg.set_schedule(run, f.get('lease_id'), f.get('start'), f.get('end'), days)
        return f'Horário guardado: sem internet das {f.get("start")} às {f.get("end")}.', \
            f'{f.get("label")}: {f.get("start")}-{f.get("end")} {",".join(days)}'
    if action == 'schedule_clear':
        lease = mkcfg.clear_schedule(run, f.get('lease_id'))
        return 'Horário removido.', f'{lease["mac-address"]}'
    raise mkcfg.RouterError('Ação desconhecida.')


def _peer_names_by_endpoint():
    """IP público -> nomes dos peers WireGuard ligados a partir dele (para as
    ligações da página Segurança dizerem quem são)."""
    try:
        out = mikrotik_run(':foreach i in=[/interface wireguard peers find where current-endpoint-address!=""] do={'
                           ':put ([/interface wireguard peers get $i current-endpoint-address] . "|" . '
                           '[/interface wireguard peers get $i comment] . "|" . '
                           '[/interface wireguard peers get $i name])}\n')
    except Exception:
        return {}
    names = {}
    for line in out.splitlines():
        parts = line.strip().split('|')
        if len(parts) == 3 and parts[0]:
            names.setdefault(parts[0], []).append(parts[1] or parts[2])
    return {ip: ', '.join(sorted(set(n))) for ip, n in names.items()}


@app.route('/mikrotik')
@login_required
def mikrotik_page():
    tab = request.args.get('tab', 'sistema')
    if tab not in dict(MK_TABS):
        tab = 'sistema'
    data, error = {}, None
    try:
        run = mikrotik_run
        if tab == 'sistema':
            data['system'] = mkcfg.get_system(run)
            data['timezones'] = _timezones()
        elif tab == 'rede':
            data['dhcp'] = mkcfg.get_dhcp(run)
            data['lease_times'] = mkcfg.LEASE_TIMES
            data['lease_time_current'] = mkcfg.lease_time_label(data['dhcp']['server'].get('lease-time'))
        elif tab == 'portas':
            data['forwards'] = mkcfg.list_port_forwards(run)
            data['wan'] = mkcfg.get_wan(run)
            data['leases'] = mkcfg.get_dhcp(run)['leases']
        elif tab == 'firewall':
            data['rules'] = mkcfg.list_filter_rules(run)
        elif tab == 'controlo':
            data['leases'] = mkcfg.get_dhcp(run)['leases']
            data['control'] = mkcfg.get_control(run)
            data['days'] = mkcfg.DAYS
            data['day_names'] = mkcfg.DAY_NAMES
        elif tab == 'seguranca':
            vista = request.args.get('vista', 'resumo')
            if vista not in SEC_VIEWS:
                vista = 'resumo'
            data['vista'] = vista
            data.update({'dash': None, 'outbound': [], 'events': None})
            # A recolha (lenta: lê 1500 linhas do router) corre sozinha a cada 5 min;
            # a página só a força se nunca correu ou se pedirem "Atualizar agora".
            if request.args.get('atualizar') or time.time() - _sec_last_collect > SEC_COLLECT_INTERVAL + 60:
                try:
                    sec_collect()
                except Exception as exc:
                    print(f'[segurança] recolha falhou: {exc}', flush=True)
            data['collected_ago'] = int((time.time() - _sec_last_collect) / 60) if _sec_last_collect else None
            data['hide_noise'] = request.args.get('ruido') != '1'
            days = request.args.get('dias', '7')
            data['days'] = int(days) if days in ('1', '7', '30') else 7
            if vista in ('resumo', 'entradas', 'router'):
                data['events'] = sec_history(data['days'] if vista == 'entradas' else 7,
                                             data['hide_noise'] if vista == 'entradas' else True)
            if vista in ('resumo', 'protecao'):
                data['wan'] = mkcfg.get_wan(run)
                data['sec'] = mkcfg.get_security_logging(run)
                data['autoban'] = mkcfg.get_autoban(run)
                data['autoban_ports'] = mkcfg.AUTOBAN_PORTS
                data['banned'] = mkcfg.list_banned(run)
                data['ban_timeouts'] = mkcfg.BAN_TIMEOUTS
            if vista in ('resumo', 'protecao', 'router'):
                data['exposure'] = mkcfg.get_exposure(run, logins=_db_logins() if vista == 'router' else None)
            if vista in ('resumo', 'aparelhos'):
                data['outbound'] = _outbound_cached(force=bool(request.args.get('atualizar')))
            if vista == 'resumo':
                data['dash'] = sec_dashboard(data['outbound'], data['events'], data['exposure'],
                                             data['autoban'], data['banned'], data['sec'])
            if vista == 'entradas':
                data['sec'] = mkcfg.get_security_logging(run)
                data['ipinfo'] = ip_info([r['ip'] for r in data['events']['by_ip']], wait=0.5)
                for i in data['ipinfo'].values():
                    i['scanner'] = mkcfg.scanner_label(i.get('ptr', ''), i.get('org', ''))
                wan = mkcfg.get_wan(run)
                data['incoming'] = mkcfg.get_incoming_connections(run, wan['address'])
                data['peer_names'] = _peer_names_by_endpoint()
            if vista == 'router':
                data['telegram'] = bool(os.environ.get('TELEGRAM_TOKEN') and os.environ.get('TELEGRAM_CHAT_ID'))
    except Exception as exc:
        error = f'Não consegui ler a configuração do MikroTik: {exc}'
    return render_template('mikrotik.html', tab=tab, tabs=MK_TABS, error=error,
                           lan=LAN_NETWORK, **data)


@app.route('/mikrotik/action', methods=['POST'])
@login_required
def mikrotik_action():
    action = request.form.get('action', '')
    tab = request.form.get('tab', 'sistema')
    if tab not in dict(MK_TABS):
        tab = 'sistema'
    try:
        _backup_before_change()
        message, detail = _mk_action(action, request.form)
    except mkcfg.RouterError as exc:
        flash(str(exc))
    except Exception as exc:
        flash(f'Erro a falar com o MikroTik: {exc}')
    else:
        log_action(f'mikrotik_{action}', detail or '')
        flash(message)
    vista = request.form.get('vista', '')
    return redirect(url_for('mikrotik_page', tab=tab, vista=vista if vista in SEC_VIEWS else None))


if __name__ == '__main__':
    init_db()
    migrate_db()
    port = int(os.environ.get('PORT', 5000))
    threading.Thread(target=auto_backup_loop, daemon=True, name='auto-backup').start()
    threading.Thread(target=sec_collect_loop, daemon=True, name='sec-collect').start()
    app.run(host='0.0.0.0', port=port, debug=False)
