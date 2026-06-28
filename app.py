import os
import random
import string
import subprocess
import sqlite3
import hashlib
import secrets
import time
import json
import io
import tarfile
import tempfile
import psutil
from datetime import datetime
from functools import wraps
from flask import Flask, render_template, request, redirect, url_for, session, flash, jsonify, Response
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
import docker
import re

def strip_ansi(text):
    return re.sub(r'\x1b\[[0-9;]*m', '', text)

app = Flask(__name__)
secret_key_file = os.path.join(os.path.dirname(os.path.abspath(__file__)), '.secret_key')
if os.path.exists(secret_key_file):
    with open(secret_key_file, 'r') as f:
        app.secret_key = f.read().strip()
else:
    app.secret_key = secrets.token_hex(32)
    with open(secret_key_file, 'w') as f:
        f.write(app.secret_key)
app.config['MAX_CONTENT_LENGTH'] = 2 * 1024 * 1024 * 1024

limiter = Limiter(
    app=app,
    key_func=get_remote_address,
    default_limits=[],
    storage_uri="memory://"
)

DATABASE = 'database.db'
SERVER_LIMIT = 5
client = docker.from_env()

def get_db():
    conn = sqlite3.connect(DATABASE)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT UNIQUE NOT NULL,
            email TEXT UNIQUE NOT NULL,
            password TEXT NOT NULL,
            api_key TEXT,
            is_admin INTEGER DEFAULT 0,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    ''')
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS vps (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            node_id INTEGER DEFAULT NULL,
            container_id TEXT,
            container_name TEXT,
            ssh_command TEXT,
            status TEXT DEFAULT 'creating',
            os_type TEXT DEFAULT 'ubuntu-22.04',
            ram TEXT DEFAULT '2GB',
            cpu TEXT DEFAULT '1 vCPU',
            disk TEXT DEFAULT '20GB',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (user_id) REFERENCES users(id),
            FOREIGN KEY (node_id) REFERENCES nodes(id)
        )
    ''')
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS port_forwards (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            vps_id INTEGER NOT NULL,
            local_port INTEGER NOT NULL,
            remote_port INTEGER NOT NULL,
            serveo_url TEXT,
            status TEXT DEFAULT 'active',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (user_id) REFERENCES users(id),
            FOREIGN KEY (vps_id) REFERENCES vps(id)
        )
    ''')
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS activity_log (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            action TEXT NOT NULL,
            resource TEXT,
            details TEXT,
            ip_address TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (user_id) REFERENCES users(id)
        )
    ''')
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS settings (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            site_name TEXT DEFAULT 'VPS Manager',
            site_description TEXT DEFAULT 'High-Performance VPS Management Panel',
            footer_text TEXT DEFAULT 'Powered by VPS Manager',
            timezone TEXT DEFAULT 'UTC',
            registration_enabled INTEGER DEFAULT 1,
            logo_url TEXT DEFAULT '/static/img/logo.png',
            favicon_url TEXT DEFAULT '/static/img/favicon.ico',
            cpu_threshold INTEGER DEFAULT 90,
            ram_threshold INTEGER DEFAULT 90,
            max_vps_per_user INTEGER DEFAULT 5,
            max_ports_per_user INTEGER DEFAULT 20
        )
    ''')
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS nodes (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT NOT NULL,
            hostname TEXT NOT NULL,
            node_url TEXT DEFAULT '',
            api_key TEXT DEFAULT '',
            status TEXT DEFAULT 'online',
            vps_count INTEGER DEFAULT 0,
            max_vps INTEGER DEFAULT 500,
            cpu_usage REAL DEFAULT 0,
            ram_usage REAL DEFAULT 0,
            is_local INTEGER DEFAULT 1,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    ''')
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS system_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            level TEXT DEFAULT 'info',
            message TEXT NOT NULL,
            source TEXT DEFAULT 'system',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    ''')
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS backups (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            vps_id INTEGER NOT NULL,
            user_id INTEGER NOT NULL,
            name TEXT NOT NULL,
            docker_image TEXT NOT NULL,
            size_mb REAL DEFAULT 0,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (vps_id) REFERENCES vps(id),
            FOREIGN KEY (user_id) REFERENCES users(id)
        )
    ''')
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS vps_shares (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            vps_id INTEGER NOT NULL,
            shared_with INTEGER NOT NULL,
            shared_by INTEGER NOT NULL,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (vps_id) REFERENCES vps(id),
            FOREIGN KEY (shared_with) REFERENCES users(id),
            FOREIGN KEY (shared_by) REFERENCES users(id)
        )
    ''')
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS tickets (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            subject TEXT NOT NULL,
            status TEXT DEFAULT 'open',
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (user_id) REFERENCES users(id)
        )
    ''')
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS ticket_replies (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ticket_id INTEGER NOT NULL,
            user_id INTEGER NOT NULL,
            message TEXT NOT NULL,
            is_admin INTEGER DEFAULT 0,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (ticket_id) REFERENCES tickets(id),
            FOREIGN KEY (user_id) REFERENCES users(id)
        )
    ''')
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS vps_schedules (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            vps_id INTEGER NOT NULL,
            user_id INTEGER NOT NULL,
            action TEXT NOT NULL,
            time TEXT NOT NULL,
            days TEXT DEFAULT 'everyday',
            enabled INTEGER DEFAULT 1,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (vps_id) REFERENCES vps(id),
            FOREIGN KEY (user_id) REFERENCES users(id)
        )
    ''')
    conn.commit()

    migrations = [
        ("ALTER TABLE settings ADD COLUMN port_forwarding_method TEXT DEFAULT 'serveo'", []),
        ("ALTER TABLE settings ADD COLUMN public_ipv4 TEXT DEFAULT ''", []),
        ("ALTER TABLE port_forwards ADD COLUMN method TEXT DEFAULT 'serveo'", []),
        ("ALTER TABLE port_forwards ADD COLUMN socat_pid INTEGER DEFAULT NULL", []),
        ("ALTER TABLE users ADD COLUMN is_banned INTEGER DEFAULT 0", []),
        ("ALTER TABLE users ADD COLUMN role TEXT DEFAULT 'user'", []),
        ("ALTER TABLE settings ADD COLUMN icon_path TEXT DEFAULT ''", []),
        ("ALTER TABLE settings ADD COLUMN rate_limit_auth INTEGER DEFAULT 10", []),
        ("ALTER TABLE settings ADD COLUMN rate_limit_api INTEGER DEFAULT 60", []),
        ("ALTER TABLE settings ADD COLUMN rate_limit_heavy INTEGER DEFAULT 5", []),
        ("ALTER TABLE vps ADD COLUMN max_backups INTEGER DEFAULT 0", []),
        ("ALTER TABLE vps ADD COLUMN expires_at TIMESTAMP DEFAULT NULL", []),
        ("ALTER TABLE settings ADD COLUMN default_vps_days INTEGER DEFAULT 0", []),
    ]
    for sql, params in migrations:
        try:
            conn.execute(sql, params)
        except:
            pass
    conn.commit()
    conn.close()

def hash_password(password):
    return hashlib.sha256(password.encode()).hexdigest()

def generate_api_key():
    return 'fwa-' + ''.join(random.choices(string.ascii_lowercase + string.digits, k=32))

def log_activity(user_id, action, resource=None, details=None, ip_address=None):
    conn = get_db()
    conn.execute('INSERT INTO activity_log (user_id, action, resource, details, ip_address) VALUES (?, ?, ?, ?, ?)',
                (user_id, action, resource, details, ip_address))
    conn.commit()
    conn.close()

def add_log(level, message, source='system'):
    conn = get_db()
    conn.execute('INSERT INTO system_logs (level, message, source) VALUES (?, ?, ?)',
                (level, message, source))
    conn.commit()
    conn.close()

def migrate_nodes():
    conn = get_db()
    try:
        conn.execute('ALTER TABLE nodes ADD COLUMN node_url TEXT DEFAULT ""')
    except:
        pass
    try:
        conn.execute('ALTER TABLE nodes ADD COLUMN api_key TEXT DEFAULT ""')
    except:
        pass
    try:
        conn.execute('ALTER TABLE vps ADD COLUMN node_id INTEGER DEFAULT NULL')
    except:
        pass
    try:
        conn.execute('ALTER TABLE settings ADD COLUMN max_ports_per_user INTEGER DEFAULT 20')
    except:
        pass
    try:
        conn.execute('ALTER TABLE settings ADD COLUMN icon_path TEXT DEFAULT ""')
    except:
        pass
    try:
        conn.execute('ALTER TABLE settings ADD COLUMN rate_limit_auth INTEGER DEFAULT 10')
    except:
        pass
    try:
        conn.execute('ALTER TABLE settings ADD COLUMN rate_limit_api INTEGER DEFAULT 60')
    except:
        pass
    try:
        conn.execute('ALTER TABLE settings ADD COLUMN rate_limit_heavy INTEGER DEFAULT 5')
    except:
        pass
    try:
        conn.execute('ALTER TABLE users ADD COLUMN is_banned INTEGER DEFAULT 0')
    except:
        pass
    try:
        conn.execute("ALTER TABLE users ADD COLUMN role TEXT DEFAULT 'user'")
    except:
        pass
    # Set first admin as owner
    try:
        conn.execute("UPDATE users SET role = 'owner' WHERE is_admin = 1 AND id = (SELECT MIN(id) FROM users WHERE is_admin = 1)")
    except:
        pass
    conn.commit()
    conn.close()

def call_node_api(node_url, api_key, endpoint, method='GET', data=None, files=None, stream=False):
    import requests as req
    url = f"{node_url.rstrip('/')}{endpoint}"
    try:
        if files:
            headers = {'X-API-Key': api_key}
            if method == 'POST':
                r = req.post(url, headers=headers, data=data, files=files, timeout=300, stream=stream)
            else:
                return {'error': 'Files only supported with POST'}, 400
        else:
            headers = {'X-API-Key': api_key, 'Content-Type': 'application/json'}
            if method == 'GET':
                r = req.get(url, headers=headers, timeout=30, stream=stream)
            elif method == 'POST':
                r = req.post(url, headers=headers, json=data, timeout=30, stream=stream)
            elif method == 'DELETE':
                r = req.delete(url, headers=headers, timeout=30)
            else:
                return {'error': 'Invalid method'}, 400
        if stream:
            return r, r.status_code
        return r.json(), r.status_code
    except req.exceptions.ConnectionError:
        return {'error': 'Node unreachable'}, 502
    except req.exceptions.Timeout:
        return {'error': 'Node timeout'}, 504
    except Exception as e:
        return {'error': str(e)}, 500

def get_node_for_vps(vps_id):
    conn = get_db()
    vps = conn.execute('SELECT * FROM vps WHERE id = ?', (vps_id,)).fetchone()
    if not vps:
        conn.close()
        return None, None
    node = conn.execute('SELECT * FROM nodes WHERE id = ?', (vps['node_id'],)).fetchone() if vps['node_id'] else None
    if not node:
        node = conn.execute('SELECT * FROM nodes WHERE is_local = 1 LIMIT 1').fetchone()
    conn.close()
    return vps, node

def get_settings():
    conn = get_db()
    settings = conn.execute('SELECT * FROM settings LIMIT 1').fetchone()
    if not settings:
        conn.execute('INSERT INTO settings DEFAULT VALUES')
        conn.commit()
        settings = conn.execute('SELECT * FROM settings LIMIT 1').fetchone()
    conn.close()
    return settings

def get_rate_limit(tier='api'):
    settings = get_settings()
    defaults = {'auth': '10/minute', 'api': '60/minute', 'heavy': '5/minute'}
    col = f'rate_limit_{tier}'
    if col in settings.keys():
        val = settings[col]
        if val and int(val) > 0:
            return f"{val}/minute"
    return defaults.get(tier, '60/minute')

def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user_id' not in session:
            flash('Please login first', 'error')
            return redirect(url_for('login'))
        conn = get_db()
        user = conn.execute('SELECT is_banned FROM users WHERE id = ?', (session['user_id'],)).fetchone()
        conn.close()
        if user and user['is_banned']:
            session.clear()
            flash('Your account has been banned', 'error')
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated_function

def admin_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'user_id' not in session:
            flash('Please login first', 'error')
            return redirect(url_for('login'))
        conn = get_db()
        user = conn.execute('SELECT * FROM users WHERE id = ?', (session['user_id'],)).fetchone()
        conn.close()
        if not user or not user['is_admin']:
            flash('Admin access required', 'error')
            return redirect(url_for('dashboard'))
        return f(*args, **kwargs)
    return decorated_function

def get_container_ip(container_id):
    try:
        import subprocess
        result = subprocess.run(
            ['docker', 'inspect', '-f', '{{range.NetworkSettings.Networks}}{{.IPAddress}}{{end}}', container_id],
            capture_output=True, text=True, timeout=10
        )
        return result.stdout.strip()
    except:
        return None

def start_socat_local(listen_ip, port, container_ip, container_port=None):
    import subprocess, os, signal, time
    if not container_port:
        container_port = port
    pidfile = f'/tmp/socat_{port}.pid'
    logfile = f'/tmp/socat_{port}.log'

    if os.path.exists(pidfile):
        try:
            with open(pidfile) as f:
                old_pid = int(f.read().strip())
            os.kill(old_pid, signal.SIGTERM)
            time.sleep(0.5)
        except:
            pass

    proc = subprocess.Popen(
        ['socat', f'TCP-LISTEN:{port},bind=0.0.0.0,reuseaddr,fork', f'TCP:{container_ip}:{container_port}'],
        stdout=open(logfile, 'w'),
        stderr=subprocess.STDOUT,
        start_new_session=True
    )

    with open(pidfile, 'w') as f:
        f.write(str(proc.pid))

    return proc.pid

def stop_socat_local(port, pid=None):
    import os, signal
    if pid:
        try:
            os.kill(int(pid), signal.SIGTERM)
        except:
            pass
    pidfile = f'/tmp/socat_{port}.pid'
    if os.path.exists(pidfile):
        try:
            with open(pidfile) as f:
                old_pid = int(f.read().strip())
            os.kill(old_pid, signal.SIGTERM)
        except:
            pass
        try:
            os.remove(pidfile)
        except:
            pass

def get_random_free_port():
    import socket
    for _ in range(20):
        port = random.randint(30000, 60000)
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            try:
                s.bind(('0.0.0.0', port))
                return port
            except OSError:
                continue
    raise Exception('No free ports available')

def generate_container_name():
    return 'vps-' + ''.join(random.choices(string.ascii_lowercase + string.digits, k=8))

@app.route('/')
def index():
    if 'user_id' in session:
        return redirect(url_for('dashboard'))
    return render_template('index.html')

@app.route('/register', methods=['GET', 'POST'])
@limiter.limit(lambda: get_rate_limit('auth'))
def register():
    settings = get_settings()
    if not settings['registration_enabled']:
        flash('Registration is currently disabled', 'error')
        return redirect(url_for('login'))

    if request.method == 'POST':
        username = request.form.get('username')
        email = request.form.get('email')
        password = request.form.get('password')
        confirm_password = request.form.get('confirm_password')

        if password != confirm_password:
            flash('Passwords do not match', 'error')
            return redirect(url_for('register'))

        if len(password) < 6:
            flash('Password must be at least 6 characters', 'error')
            return redirect(url_for('register'))

        conn = get_db()
        try:
            existing = conn.execute('SELECT * FROM users WHERE username = ? OR email = ?', (username, email)).fetchone()
            if existing:
                flash('Username or email already exists', 'error')
                return redirect(url_for('register'))

            conn.execute('INSERT INTO users (username, email, password) VALUES (?, ?, ?)',
                        (username, email, hash_password(password)))
            conn.commit()
            user = conn.execute('SELECT * FROM users WHERE username = ?', (username,)).fetchone()
            log_activity(user['id'], 'register', 'auth', json.dumps({"username": username}), request.remote_addr)
            add_log('info', f'New user registered: {username}', 'auth')
            flash('Registration successful! Please login.', 'success')
            return redirect(url_for('login'))
        except sqlite3.Error as e:
            flash(f'Registration failed: {str(e)}', 'error')
        finally:
            conn.close()

    return render_template('register.html')

@app.context_processor
def inject_settings():
    settings = get_settings()
    icon_path = settings['icon_path'] if 'icon_path' in settings.keys() else ''
    return dict(settings=settings, custom_icon=icon_path)

@app.route('/tickets')
@login_required
def tickets():
    conn = get_db()
    if session.get('is_admin'):
        ticket_list = conn.execute('''
            SELECT t.*, u.username FROM tickets t
            JOIN users u ON t.user_id = u.id
            ORDER BY t.updated_at DESC
        ''').fetchall()
    else:
        ticket_list = conn.execute('''
            SELECT t.*, u.username FROM tickets t
            JOIN users u ON t.user_id = u.id
            WHERE t.user_id = ?
            ORDER BY t.updated_at DESC
        ''', (session['user_id'],)).fetchall()
    conn.close()
    return render_template('tickets.html', tickets=ticket_list)

@app.route('/tickets/create', methods=['POST'])
@login_required
def create_ticket():
    subject = request.form.get('subject', '').strip()
    message = request.form.get('message', '').strip()
    if not subject or not message:
        flash('Subject and message required', 'error')
        return redirect(url_for('tickets'))
    conn = get_db()
    cursor = conn.execute('INSERT INTO tickets (user_id, subject) VALUES (?, ?)',
                         (session['user_id'], subject))
    ticket_id = cursor.lastrowid
    conn.execute('INSERT INTO ticket_replies (ticket_id, user_id, message, is_admin) VALUES (?, ?, ?, 0)',
                (ticket_id, session['user_id'], message))
    conn.commit()
    conn.close()
    flash('Ticket created', 'success')
    return redirect(url_for('ticket_detail', ticket_id=ticket_id))

@app.route('/tickets/<int:ticket_id>')
@login_required
def ticket_detail(ticket_id):
    conn = get_db()
    ticket = conn.execute('SELECT t.*, u.username FROM tickets t JOIN users u ON t.user_id = u.id WHERE t.id = ?',
                         (ticket_id,)).fetchone()
    if not ticket:
        flash('Ticket not found', 'error')
        conn.close()
        return redirect(url_for('tickets'))
    if ticket['user_id'] != session['user_id'] and not session.get('is_admin'):
        flash('Ticket not found', 'error')
        conn.close()
        return redirect(url_for('tickets'))
    replies = conn.execute('''
        SELECT r.*, u.username FROM ticket_replies r
        JOIN users u ON r.user_id = u.id
        WHERE r.ticket_id = ?
        ORDER BY r.created_at ASC
    ''', (ticket_id,)).fetchall()
    conn.close()
    return render_template('ticket_detail.html', ticket=ticket, replies=replies)

@app.route('/tickets/<int:ticket_id>/reply', methods=['POST'])
@login_required
def reply_ticket(ticket_id):
    message = request.form.get('message', '').strip()
    if not message:
        flash('Message required', 'error')
        return redirect(url_for('ticket_detail', ticket_id=ticket_id))
    conn = get_db()
    ticket = conn.execute('SELECT * FROM tickets WHERE id = ?', (ticket_id,)).fetchone()
    if not ticket:
        flash('Ticket not found', 'error')
        conn.close()
        return redirect(url_for('tickets'))
    if ticket['user_id'] != session['user_id'] and not session.get('is_admin'):
        flash('Ticket not found', 'error')
        conn.close()
        return redirect(url_for('tickets'))
    is_admin = 1 if session.get('is_admin') else 0
    conn.execute('INSERT INTO ticket_replies (ticket_id, user_id, message, is_admin) VALUES (?, ?, ?, ?)',
                (ticket_id, session['user_id'], message, is_admin))
    conn.execute('UPDATE tickets SET updated_at = CURRENT_TIMESTAMP WHERE id = ?', (ticket_id,))
    conn.commit()
    conn.close()
    return redirect(url_for('ticket_detail', ticket_id=ticket_id))

@app.route('/tickets/<int:ticket_id>/close', methods=['POST'])
@login_required
def close_ticket(ticket_id):
    conn = get_db()
    ticket = conn.execute('SELECT * FROM tickets WHERE id = ?', (ticket_id,)).fetchone()
    if not ticket:
        flash('Ticket not found', 'error')
        conn.close()
        return redirect(url_for('tickets'))
    if ticket['user_id'] != session['user_id'] and not session.get('is_admin'):
        flash('Ticket not found', 'error')
        conn.close()
        return redirect(url_for('tickets'))
    conn.execute("UPDATE tickets SET status = 'closed' WHERE id = ?", (ticket_id,))
    conn.commit()
    conn.close()
    flash('Ticket closed', 'success')
    return redirect(url_for('ticket_detail', ticket_id=ticket_id))

@app.route('/tickets/<int:ticket_id>/reopen', methods=['POST'])
@login_required
def reopen_ticket(ticket_id):
    conn = get_db()
    ticket = conn.execute('SELECT * FROM tickets WHERE id = ?', (ticket_id,)).fetchone()
    if not ticket:
        flash('Ticket not found', 'error')
        conn.close()
        return redirect(url_for('tickets'))
    if ticket['user_id'] != session['user_id'] and not session.get('is_admin'):
        flash('Ticket not found', 'error')
        conn.close()
        return redirect(url_for('tickets'))
    conn.execute("UPDATE tickets SET status = 'open' WHERE id = ?", (ticket_id,))
    conn.commit()
    conn.close()
    flash('Ticket reopened', 'success')
    return redirect(url_for('ticket_detail', ticket_id=ticket_id))

@app.route('/tickets/<int:ticket_id>/delete', methods=['POST'])
@login_required
def delete_ticket(ticket_id):
    conn = get_db()
    ticket = conn.execute('SELECT * FROM tickets WHERE id = ?', (ticket_id,)).fetchone()
    if not ticket:
        flash('Ticket not found', 'error')
        conn.close()
        return redirect(url_for('tickets'))
    if ticket['user_id'] != session['user_id'] and not session.get('is_admin'):
        flash('Ticket not found', 'error')
        conn.close()
        return redirect(url_for('tickets'))
    conn.execute('DELETE FROM ticket_replies WHERE ticket_id = ?', (ticket_id,))
    conn.execute('DELETE FROM tickets WHERE id = ?', (ticket_id,))
    conn.commit()
    conn.close()
    flash('Ticket deleted', 'success')
    return redirect(url_for('tickets'))

@app.route('/login', methods=['GET', 'POST'])
@limiter.limit(lambda: get_rate_limit('auth'))
def login():
    if request.method == 'POST':
        username = request.form.get('username')
        password = request.form.get('password')

        conn = get_db()
        user = conn.execute('SELECT * FROM users WHERE username = ? AND password = ?',
                          (username, hash_password(password))).fetchone()
        conn.close()

        if user:
            if user['is_banned']:
                flash('Your account has been banned', 'error')
                return redirect(url_for('login'))
            session['user_id'] = user['id']
            session['username'] = user['username']
            session['is_admin'] = user['is_admin']
            log_activity(user['id'], 'login', 'auth', json.dumps({"ip": request.remote_addr}), request.remote_addr)
            add_log('info', f'User logged in: {username}', 'auth')
            flash('Login successful!', 'success')
            if user['is_admin']:
                return redirect(url_for('admin_panel'))
            return redirect(url_for('dashboard'))
        else:
            flash('Invalid username or password', 'error')

    return render_template('login.html')

@app.route('/logout')
def logout():
    if 'user_id' in session:
        log_activity(session['user_id'], 'logout', 'auth', None, request.remote_addr)
    session.clear()
    flash('Logged out successfully', 'success')
    return redirect(url_for('index'))

@app.route('/dashboard')
@login_required
def dashboard():
    conn = get_db()
    user_vps = conn.execute('SELECT *, NULL as shared_by FROM vps WHERE user_id = ?', (session['user_id'],)).fetchall()
    shared_vps = conn.execute('''
        SELECT v.*, u.username as shared_by
        FROM vps v
        JOIN vps_shares s ON v.id = s.vps_id
        JOIN users u ON s.shared_by = u.id
        WHERE s.shared_with = ?
    ''', (session['user_id'],)).fetchall()
    vps_list = list(user_vps) + list(shared_vps)
    settings = get_settings()

    total_cpu = 0
    total_ram = 0
    total_storage = 0
    for vps in vps_list:
        cpu_str = vps['cpu'].replace(' vCPU', '').replace(' core', '')
        total_cpu += int(cpu_str) if cpu_str.isdigit() else 1
        ram_str = vps['ram'].replace('GB', '')
        total_ram += int(ram_str) if ram_str.isdigit() else 2
        disk_str = vps['disk'].replace('GB', '')
        total_storage += int(disk_str) if disk_str.isdigit() else 20

    conn.close()
    return render_template('dashboard.html', vps_list=vps_list, settings=settings,
                         total_cpu=total_cpu, total_ram=total_ram, total_storage=total_storage)

@app.route('/profile', methods=['GET', 'POST'])
@login_required
def profile():
    conn = get_db()
    user = conn.execute('SELECT * FROM users WHERE id = ?', (session['user_id'],)).fetchone()
    activity = conn.execute('SELECT * FROM activity_log WHERE user_id = ? ORDER BY created_at DESC LIMIT 10',
                          (session['user_id'],)).fetchall()

    if request.method == 'POST':
        username = request.form.get('username')
        email = request.form.get('email')
        current_password = request.form.get('current_password')
        new_password = request.form.get('new_password')
        confirm_password = request.form.get('confirm_password')

        if hash_password(current_password) != user['password']:
            flash('Current password is incorrect', 'error')
        elif new_password and new_password != confirm_password:
            flash('New passwords do not match', 'error')
        elif new_password and len(new_password) < 6:
            flash('Password must be at least 6 characters', 'error')
        else:
            if new_password:
                conn.execute('UPDATE users SET username = ?, email = ?, password = ? WHERE id = ?',
                           (username, email, hash_password(new_password), session['user_id']))
            else:
                conn.execute('UPDATE users SET username = ?, email = ? WHERE id = ?',
                           (username, email, session['user_id']))
            conn.commit()
            session['username'] = username
            log_activity(session['user_id'], 'update_profile', 'settings', None, request.remote_addr)
            flash('Profile updated successfully', 'success')

    conn.close()
    return render_template('profile.html', user=user, activity=activity)

@app.route('/profile/regen-api', methods=['POST'])
@admin_required
def regen_api_key():
    conn = get_db()
    user = conn.execute('SELECT * FROM users WHERE id = ?', (session['user_id'],)).fetchone()
    if not user['is_admin']:
        flash('Only admins can manage API keys', 'error')
        conn.close()
        return redirect(url_for('profile'))
    new_key = generate_api_key()
    conn.execute('UPDATE users SET api_key = ? WHERE id = ?', (new_key, session['user_id']))
    conn.commit()
    conn.close()
    log_activity(session['user_id'], 'regen_api_key', 'security', None, request.remote_addr)
    flash('API key regenerated', 'success')
    return redirect(url_for('profile'))

@app.route('/vps/<int:vps_id>')
@login_required
def vps_detail(vps_id):
    vps, node = get_node_for_vps(vps_id)
    if not vps:
        flash('VPS not found', 'error')
        return redirect(url_for('dashboard'))

    conn = get_db()
    is_owner = vps['user_id'] == session['user_id']
    is_shared = conn.execute('SELECT * FROM vps_shares WHERE vps_id = ? AND shared_with = ?',
                            (vps_id, session['user_id'])).fetchone()
    if not is_owner and not is_shared and not session.get('is_admin'):
        flash('VPS not found', 'error')
        conn.close()
        return redirect(url_for('dashboard'))

    backups = conn.execute('SELECT * FROM backups WHERE vps_id = ? ORDER BY created_at DESC', (vps_id,)).fetchall()
    shares = conn.execute('''
        SELECT s.*, u.username FROM vps_shares s
        JOIN users u ON s.shared_with = u.id
        WHERE s.vps_id = ?
    ''', (vps_id,)).fetchall()
    shared_by = None
    if not is_owner:
        row = conn.execute('SELECT s.*, u.username FROM vps_shares s JOIN users u ON s.shared_by = u.id WHERE s.vps_id = ? AND s.shared_with = ?',
                          (vps_id, session['user_id'])).fetchone()
        if row:
            shared_by = row['username']
    conn.close()

    container_status = 'unknown'
    if vps['container_id']:
        if node and not node['is_local']:
            resp, code = call_node_api(node['node_url'], node['api_key'], f"/api/container/{vps['container_id']}/status")
            if code == 200:
                container_status = resp.get('state', 'unknown')
            else:
                container_status = 'not_found'
        else:
            try:
                container = client.containers.get(vps['container_id'])
                container_status = container.status
            except:
                container_status = 'not_found'

    return render_template('vps_detail.html', vps=vps, container_status=container_status, backups=backups,
                         shares=shares, shared_by=shared_by, is_owner=is_owner)

@app.route('/schedules')
@login_required
def schedules():
    conn = get_db()
    schedule_list = conn.execute('''
        SELECT s.*, v.container_name FROM vps_schedules s
        JOIN vps v ON s.vps_id = v.id
        WHERE s.user_id = ?
        ORDER BY s.created_at DESC
    ''', (session['user_id'],)).fetchall()
    user_vps = conn.execute('SELECT * FROM vps WHERE user_id = ?', (session['user_id'],)).fetchall()
    conn.close()
    return render_template('schedules.html', schedules=schedule_list, user_vps=user_vps)

@app.route('/schedules/create', methods=['POST'])
@login_required
def create_schedule():
    vps_id = request.form.get('vps_id')
    action = request.form.get('action')
    time_val = request.form.get('time')
    days = request.form.get('days', 'everyday')
    if not all([vps_id, action, time_val]):
        flash('All fields required', 'error')
        return redirect(url_for('schedules'))
    conn = get_db()
    vps = conn.execute('SELECT * FROM vps WHERE id = ? AND user_id = ?', (vps_id, session['user_id'])).fetchone()
    if not vps:
        flash('VPS not found', 'error')
        conn.close()
        return redirect(url_for('schedules'))
    conn.execute('INSERT INTO vps_schedules (vps_id, user_id, action, time, days) VALUES (?, ?, ?, ?, ?)',
                (vps_id, session['user_id'], action, time_val, days))
    conn.commit()
    conn.close()
    flash('Schedule created', 'success')
    return redirect(url_for('schedules'))

@app.route('/schedules/<int:schedule_id>/toggle', methods=['POST'])
@login_required
def toggle_schedule(schedule_id):
    conn = get_db()
    schedule = conn.execute('SELECT * FROM vps_schedules WHERE id = ? AND user_id = ?',
                           (schedule_id, session['user_id'])).fetchone()
    if not schedule:
        flash('Schedule not found', 'error')
        conn.close()
        return redirect(url_for('schedules'))
    new_val = 0 if schedule['enabled'] else 1
    conn.execute('UPDATE vps_schedules SET enabled = ? WHERE id = ?', (new_val, schedule_id))
    conn.commit()
    conn.close()
    flash('Schedule updated', 'success')
    return redirect(url_for('schedules'))

@app.route('/schedules/<int:schedule_id>/delete', methods=['POST'])
@login_required
def delete_schedule(schedule_id):
    conn = get_db()
    schedule = conn.execute('SELECT * FROM vps_schedules WHERE id = ? AND user_id = ?',
                           (schedule_id, session['user_id'])).fetchone()
    if not schedule:
        flash('Schedule not found', 'error')
        conn.close()
        return redirect(url_for('schedules'))
    conn.execute('DELETE FROM vps_schedules WHERE id = ?', (schedule_id,))
    conn.commit()
    conn.close()
    flash('Schedule deleted', 'success')
    return redirect(url_for('schedules'))

def check_schedules():
    try:
        from datetime import datetime
        now = datetime.now()
        current_time = now.strftime('%H:%M')
        day_names = ['monday', 'tuesday', 'wednesday', 'thursday', 'friday', 'saturday', 'sunday']
        current_day = day_names[now.weekday()]
        conn = get_db()
        schedules = conn.execute('''
            SELECT s.*, v.container_id, v.container_name, v.status
            FROM vps_schedules s
            JOIN vps v ON s.vps_id = v.id
            WHERE s.enabled = 1 AND s.time = ?
        ''', (current_time,)).fetchall()
        for schedule in schedules:
            days = schedule['days']
            if days == 'everyday' or current_day in days.split(','):
                try:
                    if schedule['action'] == 'start' and schedule['status'] != 'running':
                        container = client.containers.get(schedule['container_id'])
                        container.start()
                        conn.execute('UPDATE vps SET status = ? WHERE id = ?', ('running', schedule['vps_id']))
                    elif schedule['action'] == 'stop' and schedule['status'] != 'stopped':
                        container = client.containers.get(schedule['container_id'])
                        container.stop()
                        conn.execute('UPDATE vps SET status = ? WHERE id = ?', ('stopped', schedule['vps_id']))
                    elif schedule['action'] == 'restart':
                        container = client.containers.get(schedule['container_id'])
                        container.restart()
                        conn.execute('UPDATE vps SET status = ? WHERE id = ?', ('running', schedule['vps_id']))
                except:
                    pass
        conn.commit()
        conn.close()
    except:
        pass

def user_has_vps_access(vps_id, user_id, is_admin=False):
    conn = get_db()
    vps = conn.execute('SELECT * FROM vps WHERE id = ?', (vps_id,)).fetchone()
    if not vps:
        conn.close()
        return None, None
    if vps['user_id'] == user_id or is_admin:
        conn.close()
        return vps, None
    shared = conn.execute('SELECT 1 FROM vps_shares WHERE vps_id = ? AND shared_with = ?',
                         (vps_id, user_id)).fetchone()
    conn.close()
    if shared:
        return vps, None
    return None, None

@app.route('/vps/<int:vps_id>/files')
@login_required
def file_manager(vps_id):
    vps, node = get_node_for_vps(vps_id)
    if not vps:
        flash('VPS not found', 'error')
        return redirect(url_for('dashboard'))
    access, _ = user_has_vps_access(vps_id, session['user_id'], session.get('is_admin'))
    if not access:
        flash('VPS not found', 'error')
        return redirect(url_for('dashboard'))
    path = request.args.get('path', '/')
    if not path.startswith('/'):
        path = '/' + path
    files = []
    try:
        if node and not node['is_local']:
            resp, code = call_node_api(node['node_url'], node['api_key'],
                                      f"/api/container/{vps['container_id']}/files",
                                      method='POST', json={'path': path})
            if code == 200:
                files = resp.get('files', [])
        else:
            container = client.containers.get(vps['container_id'])
            exit_code, output = container.exec_run(f'ls -la {path}', user='root')
            if exit_code == 0:
                for line in output.decode().strip().split('\n')[1:]:
                    parts = line.split(None, 8)
                    if len(parts) >= 9:
                        files.append({'name': parts[8], 'is_dir': parts[0].startswith('d'), 'size': parts[4], 'permissions': parts[0]})
    except:
        flash('Error reading directory', 'error')
    return render_template('file_manager.html', vps=vps, files=files, current_path=path)

@app.route('/vps/<int:vps_id>/files/read')
@login_required
def file_read(vps_id):
    vps, node = get_node_for_vps(vps_id)
    if not vps:
        return jsonify({'error': 'Not found'}), 404
    access, _ = user_has_vps_access(vps_id, session['user_id'], session.get('is_admin'))
    if not access:
        return jsonify({'error': 'Not found'}), 404
    path = request.args.get('path', '')
    try:
        if node and not node['is_local']:
            resp, code = call_node_api(node['node_url'], node['api_key'],
                                      f"/api/container/{vps['container_id']}/file_read",
                                      method='POST', json={'path': path})
            if code == 200:
                return jsonify(resp)
        else:
            container = client.containers.get(vps['container_id'])
            exit_code, output = container.exec_run(f'cat {path}', user='root')
            return jsonify({'content': output.decode(errors='replace'), 'success': exit_code == 0})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/vps/<int:vps_id>/files/write', methods=['POST'])
@login_required
def file_write(vps_id):
    vps, node = get_node_for_vps(vps_id)
    if not vps:
        return jsonify({'error': 'Not found'}), 404
    access, _ = user_has_vps_access(vps_id, session['user_id'], session.get('is_admin'))
    if not access:
        return jsonify({'error': 'Not found'}), 404
    data = request.get_json()
    path = data.get('path', '')
    content = data.get('content', '')
    try:
        if node and not node['is_local']:
            resp, code = call_node_api(node['node_url'], node['api_key'],
                                      f"/api/container/{vps['container_id']}/file_write",
                                      method='POST', json={'path': path, 'content': content})
            return jsonify(resp)
        else:
            container = client.containers.get(vps['container_id'])
            cmd = "cat > {} << 'VPSMANAGER_EOF'\n{}\nVPSMANAGER_EOF".format(path, content)
            escaped_cmd = cmd.replace('"', '\\"')
            exit_code, output = container.exec_run(f"bash -c \"{escaped_cmd}\"", user='root')
            return jsonify({'success': exit_code == 0})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/vps/<int:vps_id>/files/mkdir', methods=['POST'])
@login_required
def file_mkdir(vps_id):
    vps, node = get_node_for_vps(vps_id)
    if not vps:
        return jsonify({'error': 'Not found'}), 404
    access, _ = user_has_vps_access(vps_id, session['user_id'], session.get('is_admin'))
    if not access:
        return jsonify({'error': 'Not found'}), 404
    data = request.get_json()
    path = data.get('path', '')
    try:
        if node and not node['is_local']:
            resp, code = call_node_api(node['node_url'], node['api_key'],
                                      f"/api/container/{vps['container_id']}/exec",
                                      method='POST', json={'command': f'mkdir -p {path}'})
            return jsonify(resp)
        else:
            container = client.containers.get(vps['container_id'])
            exit_code, _ = container.exec_run(f'mkdir -p {path}', user='root')
            return jsonify({'success': exit_code == 0})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/vps/<int:vps_id>/files/delete', methods=['POST'])
@login_required
def file_delete(vps_id):
    vps, node = get_node_for_vps(vps_id)
    if not vps:
        return jsonify({'error': 'Not found'}), 404
    access, _ = user_has_vps_access(vps_id, session['user_id'], session.get('is_admin'))
    if not access:
        return jsonify({'error': 'Not found'}), 404
    data = request.get_json()
    path = data.get('path', '')
    try:
        if node and not node['is_local']:
            resp, code = call_node_api(node['node_url'], node['api_key'],
                                      f"/api/container/{vps['container_id']}/exec",
                                      method='POST', json={'command': f'rm -rf {path}'})
            return jsonify(resp)
        else:
            container = client.containers.get(vps['container_id'])
            exit_code, _ = container.exec_run(f'rm -rf {path}', user='root')
            return jsonify({'success': exit_code == 0})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/vps/<int:vps_id>/files/upload', methods=['POST'])
@login_required
def file_upload(vps_id):
    vps, node = get_node_for_vps(vps_id)
    if not vps:
        flash('VPS not found', 'error')
        return redirect(url_for('file_manager', vps_id=vps_id))
    access, _ = user_has_vps_access(vps_id, session['user_id'], session.get('is_admin'))
    if not access:
        flash('VPS not found', 'error')
        return redirect(url_for('file_manager', vps_id=vps_id))
    path = request.form.get('path', '/')
    uploaded_file = request.files.get('file')
    if not uploaded_file:
        flash('No file selected', 'error')
        return redirect(url_for('file_manager', vps_id=vps_id, path=path))
    filename = uploaded_file.filename
    temp_path = f'/tmp/{filename}'
    uploaded_file.save(temp_path)
    remote_path = f'{path.rstrip("/")}/{filename}'
    try:
        if node and not node['is_local']:
            with open(temp_path, 'rb') as f:
                resp, code = call_node_api(node['node_url'], node['api_key'],
                                          f"/api/container/{vps['container_id']}/upload",
                                          files={'file': (filename, f)})
        else:
            container = client.containers.get(vps['container_id'])
            tar_stream = io.BytesIO()
            with tarfile.open(fileobj=tar_stream, mode='w') as tar:
                info = tarfile.TarInfo(name=filename)
                file_data = open(temp_path, 'rb').read()
                info.size = len(file_data)
                tar.addfile(info, io.BytesIO(file_data))
            tar_stream.seek(0)
            container.put_archive(path.rstrip('/'), tar_stream)
        os.remove(temp_path)
        flash('File uploaded', 'success')
    except Exception as e:
        flash(f'Upload failed: {str(e)}', 'error')
        if os.path.exists(temp_path):
            os.remove(temp_path)
    return redirect(url_for('file_manager', vps_id=vps_id, path=path))

@app.route('/vps/<int:vps_id>/files/download')
@login_required
def file_download(vps_id):
    vps, node = get_node_for_vps(vps_id)
    if not vps:
        flash('VPS not found', 'error')
        return redirect(url_for('file_manager', vps_id=vps_id))
    access, _ = user_has_vps_access(vps_id, session['user_id'], session.get('is_admin'))
    if not access:
        flash('VPS not found', 'error')
        return redirect(url_for('file_manager', vps_id=vps_id))
    path = request.args.get('path', '')
    try:
        if node and not node['is_local']:
            resp, code = call_node_api(node['node_url'], node['api_key'],
                                      f"/api/container/{vps['container_id']}/download",
                                      method='POST', json={'path': path})
            if code == 200 and 'data' in resp:
                import base64
                data = base64.b64decode(resp['data'])
                return Response(data, headers={
                    'Content-Disposition': f'attachment; filename={os.path.basename(path)}',
                    'Content-Type': 'application/octet-stream'
                })
        else:
            container = client.containers.get(vps['container_id'])
            bits, _ = container.get_archive(path)
            return Response(bits, headers={
                'Content-Disposition': f'attachment; filename={os.path.basename(path)}.tar',
                'Content-Type': 'application/gzip'
            })
    except Exception as e:
        flash(f'Download failed: {str(e)}', 'error')
    return redirect(url_for('file_manager', vps_id=vps_id))

@app.route('/vps/<int:vps_id>/processes')
@login_required
def process_manager(vps_id):
    vps, node = get_node_for_vps(vps_id)
    if not vps:
        flash('VPS not found', 'error')
        return redirect(url_for('dashboard'))
    access, _ = user_has_vps_access(vps_id, session['user_id'], session.get('is_admin'))
    if not access:
        flash('VPS not found', 'error')
        return redirect(url_for('dashboard'))
    processes = []
    try:
        if node and not node['is_local']:
            resp, code = call_node_api(node['node_url'], node['api_key'],
                                      f"/api/container/{vps['container_id']}/top")
            if code == 200:
                processes = resp.get('processes', [])
        else:
            container = client.containers.get(vps['container_id'])
            exit_code, output = container.exec_run('ps aux --sort=-%cpu', user='root')
            if exit_code == 0:
                lines = output.decode().strip().split('\n')
                for line in lines[1:]:
                    parts = line.split(None, 10)
                    if len(parts) >= 11:
                        processes.append({
                            'pid': parts[1],
                            'user': parts[0],
                            'cpu': parts[2],
                            'mem': parts[3],
                            'command': parts[10]
                        })
    except:
        pass
    return render_template('process_manager.html', vps=vps, processes=processes)

@app.route('/vps/<int:vps_id>/processes/kill', methods=['POST'])
@login_required
def kill_process(vps_id):
    vps, node = get_node_for_vps(vps_id)
    if not vps:
        return jsonify({'error': 'Not found'}), 404
    access, _ = user_has_vps_access(vps_id, session['user_id'], session.get('is_admin'))
    if not access:
        return jsonify({'error': 'Not found'}), 404
    data = request.get_json()
    pid = data.get('pid', '')
    try:
        if node and not node['is_local']:
            resp, code = call_node_api(node['node_url'], node['api_key'],
                                      f"/api/container/{vps['container_id']}/exec",
                                      method='POST', json={'command': f'kill -9 {pid}'})
            return jsonify(resp)
        else:
            container = client.containers.get(vps['container_id'])
            exit_code, _ = container.exec_run(f'kill -9 {pid}', user='root')
            return jsonify({'success': exit_code == 0})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/admin')
@admin_required
def admin_panel():
    conn = get_db()
    users = conn.execute('SELECT * FROM users').fetchall()
    all_vps = conn.execute('SELECT v.*, u.username FROM vps v JOIN users u ON v.user_id = u.id').fetchall()
    nodes = conn.execute('SELECT * FROM nodes ORDER BY is_local DESC, name ASC').fetchall()
    total_users = len(users)
    total_vps = len(all_vps)
    active_vps = len([v for v in all_vps if v['status'] == 'running'])
    expiring_count = conn.execute("SELECT COUNT(*) as c FROM vps WHERE expires_at IS NOT NULL AND expires_at > datetime('now') AND expires_at < datetime('now', '+7 days')").fetchone()['c']
    settings = get_settings()
    conn.close()
    return render_template('admin.html', users=users, vps_list=all_vps, nodes=nodes,
                         total_users=total_users, total_vps=total_vps, active_vps=active_vps,
                         expiring_count=expiring_count, settings=settings)

@app.route('/admin/create-vps', methods=['POST'])
@admin_required
@limiter.limit(lambda: get_rate_limit('heavy'))
def admin_create_vps():
    user_id = request.form.get('user_id')
    os_type = request.form.get('os_type', 'ubuntu-22.04')
    ram = request.form.get('ram', '2GB')
    cpu = request.form.get('cpu', '1 vCPU')
    disk = request.form.get('disk', '20GB')
    node_id = request.form.get('node_id')
    max_backups = request.form.get('max_backups', 0)

    if not user_id:
        flash('Please select a user', 'error')
        return redirect(url_for('admin_panel'))

    conn = get_db()
    user = conn.execute('SELECT * FROM users WHERE id = ?', (user_id,)).fetchone()

    if not user:
        flash('User not found', 'error')
        conn.close()
        return redirect(url_for('admin_panel'))

    user_vps_count = conn.execute('SELECT COUNT(*) as count FROM vps WHERE user_id = ?', (user_id,)).fetchone()['count']
    settings = get_settings()
    if user_vps_count >= settings['max_vps_per_user']:
        flash(f'User has reached the VPS limit ({settings["max_vps_per_user"]})', 'error')
        conn.close()
        return redirect(url_for('admin_panel'))

    # Get the target node
    if node_id:
        node = conn.execute('SELECT * FROM nodes WHERE id = ?', (node_id,)).fetchone()
    else:
        node = conn.execute('SELECT * FROM nodes WHERE is_local = 1 LIMIT 1').fetchone()

    if not node:
        flash('No node available', 'error')
        conn.close()
        return redirect(url_for('admin_panel'))

    container_name = generate_container_name()

    image_map = {
        'ubuntu-22.04': 'vps-ubuntu:latest',
        'ubuntu-26.04': 'vps-ubuntu26:latest',
        'debian-12': 'vps-debian:latest',
        'debian-13': 'vps-debian13:latest'
    }
    image = image_map.get(os_type, 'vps-ubuntu:latest')

    try:
        if node['is_local']:
            # Local node: use Docker directly
            container = client.containers.run(
                image,
                detach=True,
                name=container_name,
                hostname=container_name
            )
            container_id = container.id
        else:
            # Remote node: call node API
            resp, code = call_node_api(
                node['node_url'], node['api_key'],
                '/api/container/create',
                method='POST',
                data={'name': container_name, 'image': image, 'ram': ram, 'cpu': cpu, 'disk': disk}
            )
            if code != 200 or resp.get('error'):
                raise Exception(resp.get('error', 'Failed to create on remote node'))
            container_id = resp['container_id']

        settings = get_settings()
        default_days = settings['default_vps_days'] if 'default_vps_days' in settings.keys() else 0
        expires_at = None
        if default_days > 0:
            from datetime import timedelta
            expires_at = (datetime.now() + timedelta(days=default_days)).strftime('%Y-%m-%d %H:%M:%S')

        conn.execute('INSERT INTO vps (user_id, node_id, container_id, container_name, os_type, ram, cpu, disk, status, max_backups, expires_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
                    (user_id, node['id'], container_id, container_name, os_type, ram, cpu, disk, 'created', max_backups, expires_at))
        conn.commit()

        log_activity(user['id'], 'create_vps', 'vps', json.dumps({"name": container_name}), request.remote_addr)
        add_log('info', f'VPS created: {container_name} for {user["username"]} on node {node["name"]}', 'vps')
        flash(f'VPS created successfully for {user["username"]} on node {node["name"]}', 'success')
    except Exception as e:
        flash(f'Error creating VPS: {str(e)}', 'error')
    finally:
        conn.close()

    return redirect(url_for('admin_panel'))

@app.route('/vps/<int:vps_id>/transfer', methods=['POST'])
@login_required
def transfer_vps(vps_id):
    conn = get_db()
    vps = conn.execute('SELECT * FROM vps WHERE id = ?', (vps_id,)).fetchone()
    if not vps:
        flash('VPS not found', 'error')
        conn.close()
        return redirect(url_for('dashboard'))
    if vps['user_id'] != session['user_id'] and not session.get('is_admin'):
        flash('VPS not found', 'error')
        conn.close()
        return redirect(url_for('dashboard'))

    target_username = request.form.get('target_username', '').strip()
    if not target_username:
        flash('Enter a username', 'error')
        conn.close()
        return redirect(url_for('vps_detail', vps_id=vps_id))

    target = conn.execute('SELECT * FROM users WHERE username = ?', (target_username,)).fetchone()
    if not target:
        flash('User not found', 'error')
        conn.close()
        return redirect(url_for('vps_detail', vps_id=vps_id))
    if target['id'] == vps['user_id']:
        flash('VPS already belongs to this user', 'error')
        conn.close()
        return redirect(url_for('vps_detail', vps_id=vps_id))

    old_owner = conn.execute('SELECT username FROM users WHERE id = ?', (vps['user_id'],)).fetchone()
    conn.execute('UPDATE vps SET user_id = ? WHERE id = ?', (target['id'], vps_id))
    conn.commit()
    conn.close()

    log_activity(session['user_id'], 'transfer_vps', 'vps',
                json.dumps({"vps": vps['container_name'], "from": old_owner['username'] if old_owner else '?', "to": target['username']}),
                request.remote_addr)
    flash(f'VPS transferred to {target["username"]}', 'success')
    return redirect(url_for('vps_detail', vps_id=vps_id))

@app.route('/admin/vps/<int:vps_id>/transfer', methods=['POST'])
@admin_required
def admin_transfer_vps(vps_id):
    conn = get_db()
    vps = conn.execute('SELECT * FROM vps WHERE id = ?', (vps_id,)).fetchone()
    if not vps:
        flash('VPS not found', 'error')
        conn.close()
        return redirect(url_for('admin_all_vps'))

    target_username = request.form.get('target_username', '').strip()
    if not target_username:
        flash('Enter a username', 'error')
        conn.close()
        return redirect(url_for('admin_vps_detail', vps_id=vps_id))

    target = conn.execute('SELECT * FROM users WHERE username = ?', (target_username,)).fetchone()
    if not target:
        flash('User not found', 'error')
        conn.close()
        return redirect(url_for('admin_vps_detail', vps_id=vps_id))
    if target['id'] == vps['user_id']:
        flash('VPS already belongs to this user', 'error')
        conn.close()
        return redirect(url_for('admin_vps_detail', vps_id=vps_id))

    old_owner = conn.execute('SELECT username FROM users WHERE id = ?', (vps['user_id'],)).fetchone()
    conn.execute('UPDATE vps SET user_id = ? WHERE id = ?', (target['id'], vps_id))
    conn.commit()
    conn.close()

    log_activity(session['user_id'], 'transfer_vps', 'vps',
                json.dumps({"vps": vps['container_name'], "from": old_owner['username'] if old_owner else '?', "to": target['username']}),
                request.remote_addr)
    flash(f'VPS transferred to {target["username"]}', 'success')
    return redirect(url_for('admin_vps_detail', vps_id=vps_id))

@app.route('/vps/<int:vps_id>/share', methods=['POST'])
@login_required
def share_vps(vps_id):
    conn = get_db()
    vps = conn.execute('SELECT * FROM vps WHERE id = ?', (vps_id,)).fetchone()
    if not vps:
        flash('VPS not found', 'error')
        conn.close()
        return redirect(url_for('dashboard'))
    if vps['user_id'] != session['user_id'] and not session.get('is_admin'):
        flash('VPS not found', 'error')
        conn.close()
        return redirect(url_for('dashboard'))

    target_username = request.form.get('target_username', '').strip()
    if not target_username:
        flash('Enter a username', 'error')
        conn.close()
        return redirect(url_for('vps_detail', vps_id=vps_id))

    target = conn.execute('SELECT * FROM users WHERE username = ?', (target_username,)).fetchone()
    if not target:
        flash('User not found', 'error')
        conn.close()
        return redirect(url_for('vps_detail', vps_id=vps_id))
    if target['id'] == vps['user_id']:
        flash('Cannot share with yourself', 'error')
        conn.close()
        return redirect(url_for('vps_detail', vps_id=vps_id))

    existing = conn.execute('SELECT * FROM vps_shares WHERE vps_id = ? AND shared_with = ?', (vps_id, target['id'])).fetchone()
    if existing:
        flash(f'Already shared with {target["username"]}', 'error')
        conn.close()
        return redirect(url_for('vps_detail', vps_id=vps_id))

    conn.execute('INSERT INTO vps_shares (vps_id, shared_with, shared_by) VALUES (?, ?, ?)',
                (vps_id, target['id'], session['user_id']))
    conn.commit()
    conn.close()

    log_activity(session['user_id'], 'share_vps', 'vps',
                json.dumps({"vps": vps['container_name'], "shared_with": target['username']}),
                request.remote_addr)
    flash(f'VPS shared with {target["username"]}', 'success')
    return redirect(url_for('vps_detail', vps_id=vps_id))

@app.route('/vps/<int:vps_id>/unshare/<int:share_id>', methods=['POST'])
@login_required
def unshare_vps(vps_id, share_id):
    conn = get_db()
    vps = conn.execute('SELECT * FROM vps WHERE id = ?', (vps_id,)).fetchone()
    if not vps:
        flash('VPS not found', 'error')
        conn.close()
        return redirect(url_for('dashboard'))
    if vps['user_id'] != session['user_id'] and not session.get('is_admin'):
        flash('VPS not found', 'error')
        conn.close()
        return redirect(url_for('dashboard'))

    share = conn.execute('SELECT * FROM vps_shares WHERE id = ? AND vps_id = ?', (share_id, vps_id)).fetchone()
    if not share:
        flash('Share not found', 'error')
        conn.close()
        return redirect(url_for('vps_detail', vps_id=vps_id))

    conn.execute('DELETE FROM vps_shares WHERE id = ?', (share_id,))
    conn.commit()
    conn.close()

    flash('Share removed', 'success')
    return redirect(url_for('vps_detail', vps_id=vps_id))

@app.route('/admin/vps/<int:vps_id>/share', methods=['POST'])
@admin_required
def admin_share_vps(vps_id):
    conn = get_db()
    vps = conn.execute('SELECT * FROM vps WHERE id = ?', (vps_id,)).fetchone()
    if not vps:
        flash('VPS not found', 'error')
        conn.close()
        return redirect(url_for('admin_all_vps'))

    target_username = request.form.get('target_username', '').strip()
    if not target_username:
        flash('Enter a username', 'error')
        conn.close()
        return redirect(url_for('admin_vps_detail', vps_id=vps_id))

    target = conn.execute('SELECT * FROM users WHERE username = ?', (target_username,)).fetchone()
    if not target:
        flash('User not found', 'error')
        conn.close()
        return redirect(url_for('admin_vps_detail', vps_id=vps_id))
    if target['id'] == vps['user_id']:
        flash('Cannot share with yourself', 'error')
        conn.close()
        return redirect(url_for('admin_vps_detail', vps_id=vps_id))

    existing = conn.execute('SELECT * FROM vps_shares WHERE vps_id = ? AND shared_with = ?', (vps_id, target['id'])).fetchone()
    if existing:
        flash(f'Already shared with {target["username"]}', 'error')
        conn.close()
        return redirect(url_for('admin_vps_detail', vps_id=vps_id))

    conn.execute('INSERT INTO vps_shares (vps_id, shared_with, shared_by) VALUES (?, ?, ?)',
                (vps_id, target['id'], session['user_id']))
    conn.commit()
    conn.close()

    log_activity(session['user_id'], 'share_vps', 'vps',
                json.dumps({"vps": vps['container_name'], "shared_with": target['username']}),
                request.remote_addr)
    flash(f'VPS shared with {target["username"]}', 'success')
    return redirect(url_for('admin_vps_detail', vps_id=vps_id))

@app.route('/admin/vps/<int:vps_id>/unshare/<int:share_id>', methods=['POST'])
@admin_required
def admin_unshare_vps(vps_id, share_id):
    conn = get_db()
    share = conn.execute('SELECT * FROM vps_shares WHERE id = ? AND vps_id = ?', (share_id, vps_id)).fetchone()
    if not share:
        flash('Share not found', 'error')
        conn.close()
        return redirect(url_for('admin_vps_detail', vps_id=vps_id))

    conn.execute('DELETE FROM vps_shares WHERE id = ?', (share_id,))
    conn.commit()
    conn.close()

    flash('Share removed', 'success')
    return redirect(url_for('admin_vps_detail', vps_id=vps_id))

@app.route('/vps/<int:vps_id>/start', methods=['POST'])
@login_required
@limiter.limit(lambda: get_rate_limit('heavy'))
def start_vps(vps_id):
    vps, node = get_node_for_vps(vps_id)
    if not vps:
        flash('VPS not found', 'error')
        return redirect(url_for('dashboard'))
    conn = get_db()
    is_shared = conn.execute('SELECT 1 FROM vps_shares WHERE vps_id = ? AND shared_with = ?',
                           (vps_id, session['user_id'])).fetchone()
    conn.close()
    if vps['user_id'] != session['user_id'] and not is_shared and not session.get('is_admin'):
        flash('VPS not found', 'error')
        return redirect(url_for('dashboard'))

    try:
        if node['is_local']:
            container = client.containers.get(vps['container_id'])
            container.start()
        else:
            resp, code = call_node_api(node['node_url'], node['api_key'], f"/api/container/{vps['container_id']}/start", method='POST')
            if code != 200 or resp.get('error'):
                raise Exception(resp.get('error', 'Failed on remote node'))

        conn = get_db()
        conn.execute('UPDATE vps SET status = ? WHERE id = ?', ('running', vps_id))
        conn.commit()
        conn.close()
        log_activity(session['user_id'], 'start_vps', 'vps', json.dumps({"name": vps['container_name']}), request.remote_addr)
        add_log('info', f'VPS started: {vps["container_name"]}', 'vps')
        flash('VPS started successfully', 'success')
    except Exception as e:
        flash(f'Error starting VPS: {str(e)}', 'error')

    return redirect(url_for('vps_detail', vps_id=vps_id))

@app.route('/vps/<int:vps_id>/stop', methods=['POST'])
@login_required
@limiter.limit(lambda: get_rate_limit('heavy'))
def stop_vps(vps_id):
    vps, node = get_node_for_vps(vps_id)
    if not vps:
        flash('VPS not found', 'error')
        return redirect(url_for('dashboard'))
    conn = get_db()
    is_shared = conn.execute('SELECT 1 FROM vps_shares WHERE vps_id = ? AND shared_with = ?',
                           (vps_id, session['user_id'])).fetchone()
    conn.close()
    if vps['user_id'] != session['user_id'] and not is_shared and not session.get('is_admin'):
        flash('VPS not found', 'error')
        return redirect(url_for('dashboard'))

    try:
        if node['is_local']:
            container = client.containers.get(vps['container_id'])
            container.stop()
        else:
            resp, code = call_node_api(node['node_url'], node['api_key'], f"/api/container/{vps['container_id']}/stop", method='POST')
            if code != 200 or resp.get('error'):
                raise Exception(resp.get('error', 'Failed on remote node'))

        conn = get_db()
        conn.execute('UPDATE vps SET status = ? WHERE id = ?', ('stopped', vps_id))
        conn.commit()
        conn.close()
        log_activity(session['user_id'], 'stop_vps', 'vps', json.dumps({"name": vps['container_name']}), request.remote_addr)
        add_log('info', f'VPS stopped: {vps["container_name"]}', 'vps')
        flash('VPS stopped successfully', 'success')
    except Exception as e:
        flash(f'Error stopping VPS: {str(e)}', 'error')

    return redirect(url_for('vps_detail', vps_id=vps_id))

@app.route('/vps/<int:vps_id>/restart', methods=['POST'])
@login_required
@limiter.limit(lambda: get_rate_limit('heavy'))
def restart_vps(vps_id):
    vps, node = get_node_for_vps(vps_id)
    if not vps:
        flash('VPS not found', 'error')
        return redirect(url_for('dashboard'))
    conn = get_db()
    is_shared = conn.execute('SELECT 1 FROM vps_shares WHERE vps_id = ? AND shared_with = ?',
                           (vps_id, session['user_id'])).fetchone()
    conn.close()
    if vps['user_id'] != session['user_id'] and not is_shared and not session.get('is_admin'):
        flash('VPS not found', 'error')
        return redirect(url_for('dashboard'))

    try:
        if node['is_local']:
            container = client.containers.get(vps['container_id'])
            container.restart()
        else:
            resp, code = call_node_api(node['node_url'], node['api_key'], f"/api/container/{vps['container_id']}/restart", method='POST')
            if code != 200 or resp.get('error'):
                raise Exception(resp.get('error', 'Failed on remote node'))

        conn = get_db()
        conn.execute('UPDATE vps SET status = ? WHERE id = ?', ('running', vps_id))
        conn.commit()
        conn.close()
        log_activity(session['user_id'], 'restart_vps', 'vps', json.dumps({"name": vps['container_name']}), request.remote_addr)
        add_log('info', f'VPS restarted: {vps["container_name"]}', 'vps')
        flash('VPS restarted successfully', 'success')
    except Exception as e:
        flash(f'Error restarting VPS: {str(e)}', 'error')

    return redirect(url_for('vps_detail', vps_id=vps_id))

@app.route('/vps/<int:vps_id>/regen-ssh', methods=['POST'])
@login_required
def regen_ssh(vps_id):
    vps, node = get_node_for_vps(vps_id)
    if not vps:
        flash('VPS not found', 'error')
        return redirect(url_for('dashboard'))
    conn = get_db()
    is_shared = conn.execute('SELECT 1 FROM vps_shares WHERE vps_id = ? AND shared_with = ?',
                           (vps_id, session['user_id'])).fetchone()
    conn.close()
    if vps['user_id'] != session['user_id'] and not is_shared and not session.get('is_admin'):
        flash('VPS not found', 'error')
        return redirect(url_for('dashboard'))

    ssh_session_line = None

    try:
        if node['is_local']:
            container = client.containers.get(vps['container_id'])
            if container.status != 'running':
                container.start()
                import time
                time.sleep(2)
            try:
                container.exec_run('pkill sshx', stdout=True, stderr=True)
                import time
                time.sleep(1)
            except:
                pass

            exec_result = container.exec_run('sshx', stream=True)
            for line in exec_result.output:
                decoded = strip_ansi(line.decode('utf-8', errors='ignore').strip())
                if 'Link:' in decoded and 'sshx.io' in decoded:
                    ssh_session_line = decoded.split('Link:')[1].strip().split()[0]
                    break
        else:
            resp, code = call_node_api(node['node_url'], node['api_key'], f"/api/container/{vps['container_id']}/regen-ssh", method='POST', data={'method': 'sshx'})
            if code != 200 or resp.get('error'):
                raise Exception(resp.get('error', 'Failed on remote node'))
            ssh_session_line = resp.get('ssh_command')

        if ssh_session_line:
            conn = get_db()
            conn.execute('UPDATE vps SET ssh_command = ? WHERE id = ?', (ssh_session_line, vps_id))
            conn.commit()
            conn.close()
            flash('SSH credentials regenerated', 'success')
        else:
            flash('Failed to regenerate SSH credentials', 'error')
    except Exception as e:
        flash(f'Error regenerating SSH: {str(e)}', 'error')

    return redirect(url_for('vps_detail', vps_id=vps_id))

@app.route('/admin/vps/<int:vps_id>/regen-ssh', methods=['POST'])
@admin_required
def admin_regen_ssh(vps_id):
    vps, node = get_node_for_vps(vps_id)
    if not vps:
        flash('VPS not found', 'error')
        return redirect(url_for('admin_all_vps'))

    ssh_session_line = None

    try:
        if node['is_local']:
            container = client.containers.get(vps['container_id'])
            if container.status != 'running':
                container.start()
                import time
                time.sleep(2)
            try:
                container.exec_run('pkill sshx', stdout=True, stderr=True)
                import time
                time.sleep(1)
            except:
                pass

            exec_result = container.exec_run('sshx', stream=True)
            for line in exec_result.output:
                decoded = strip_ansi(line.decode('utf-8', errors='ignore').strip())
                if 'Link:' in decoded and 'sshx.io' in decoded:
                    ssh_session_line = decoded.split('Link:')[1].strip().split()[0]
                    break
        else:
            resp, code = call_node_api(node['node_url'], node['api_key'], f"/api/container/{vps['container_id']}/regen-ssh", method='POST', data={'method': 'sshx'})
            if code != 200 or resp.get('error'):
                raise Exception(resp.get('error', 'Failed on remote node'))
            ssh_session_line = resp.get('ssh_command')

        if ssh_session_line:
            conn = get_db()
            conn.execute('UPDATE vps SET ssh_command = ? WHERE id = ?', (ssh_session_line, vps_id))
            conn.commit()
            conn.close()
            flash('SSH credentials regenerated', 'success')
        else:
            flash('Failed to regenerate SSH credentials', 'error')
    except Exception as e:
        flash(f'Error regenerating SSH: {str(e)}', 'error')

    return redirect(url_for('admin_vps_detail', vps_id=vps_id))

    return redirect(url_for('admin_vps_detail', vps_id=vps_id))

@app.route('/vps/<int:vps_id>/delete', methods=['POST'])
@login_required
@limiter.limit(lambda: get_rate_limit('heavy'))
def delete_vps(vps_id):
    vps, node = get_node_for_vps(vps_id)
    if not vps or vps['user_id'] != session['user_id']:
        flash('VPS not found', 'error')
        return redirect(url_for('dashboard'))

    try:
        if node['is_local']:
            container = client.containers.get(vps['container_id'])
            container.stop()
            container.remove()
        else:
            resp, code = call_node_api(node['node_url'], node['api_key'], f"/api/container/{vps['container_id']}/delete", method='POST')
    except:
        pass

    conn = get_db()
    conn.execute('DELETE FROM port_forwards WHERE vps_id = ?', (vps_id,))
    conn.execute('DELETE FROM backups WHERE vps_id = ?', (vps_id,))
    conn.execute('DELETE FROM vps WHERE id = ?', (vps_id,))
    conn.commit()
    conn.close()

    log_activity(session['user_id'], 'delete_vps', 'vps', json.dumps({"name": vps['container_name']}), request.remote_addr)
    add_log('warning', f'VPS deleted: {vps["container_name"]}', 'vps')
    flash('VPS deleted successfully', 'success')
    return redirect(url_for('dashboard'))

@app.route('/admin/delete-vps/<int:vps_id>', methods=['POST'])
@admin_required
@limiter.limit(lambda: get_rate_limit('heavy'))
def admin_delete_vps(vps_id):
    vps, node = get_node_for_vps(vps_id)
    if not vps:
        flash('VPS not found', 'error')
        return redirect(url_for('admin_all_vps'))

    try:
        if node['is_local']:
            container = client.containers.get(vps['container_id'])
            container.stop()
            container.remove()
        else:
            resp, code = call_node_api(node['node_url'], node['api_key'], f"/api/container/{vps['container_id']}/delete", method='POST')
    except:
        pass

    conn = get_db()
    conn.execute('DELETE FROM port_forwards WHERE vps_id = ?', (vps_id,))
    conn.execute('DELETE FROM backups WHERE vps_id = ?', (vps_id,))
    conn.execute('DELETE FROM vps WHERE id = ?', (vps_id,))
    conn.commit()
    conn.close()

    add_log('warning', f'VPS deleted by admin: {vps["container_name"]}', 'vps')
    flash('VPS deleted successfully', 'success')
    return redirect(url_for('admin_all_vps'))

@app.route('/admin/start-vps/<int:vps_id>', methods=['POST'])
@admin_required
@limiter.limit(lambda: get_rate_limit('heavy'))
def admin_start_vps(vps_id):
    vps, node = get_node_for_vps(vps_id)
    if not vps:
        flash('VPS not found', 'error')
        return redirect(url_for('admin_panel'))

    try:
        if node['is_local']:
            container = client.containers.get(vps['container_id'])
            container.start()
        else:
            resp, code = call_node_api(node['node_url'], node['api_key'], f"/api/container/{vps['container_id']}/start", method='POST')
            if code != 200 or resp.get('error'):
                raise Exception(resp.get('error', 'Failed on remote node'))

        conn = get_db()
        conn.execute('UPDATE vps SET status = ? WHERE id = ?', ('running', vps_id))
        conn.commit()
        conn.close()
        add_log('info', f'VPS started by admin: {vps["container_name"]}', 'vps')
        flash('VPS started successfully', 'success')
    except Exception as e:
        flash(f'Error starting VPS: {str(e)}', 'error')

    return redirect(url_for('admin_vps_detail', vps_id=vps_id))

@app.route('/admin/stop-vps/<int:vps_id>', methods=['POST'])
@admin_required
@limiter.limit(lambda: get_rate_limit('heavy'))
def admin_stop_vps(vps_id):
    vps, node = get_node_for_vps(vps_id)
    if not vps:
        flash('VPS not found', 'error')
        return redirect(url_for('admin_panel'))

    try:
        if node['is_local']:
            container = client.containers.get(vps['container_id'])
            container.stop()
        else:
            resp, code = call_node_api(node['node_url'], node['api_key'], f"/api/container/{vps['container_id']}/stop", method='POST')
            if code != 200 or resp.get('error'):
                raise Exception(resp.get('error', 'Failed on remote node'))

        conn = get_db()
        conn.execute('UPDATE vps SET status = ? WHERE id = ?', ('stopped', vps_id))
        conn.commit()
        conn.close()
        add_log('info', f'VPS stopped by admin: {vps["container_name"]}', 'vps')
        flash('VPS stopped successfully', 'success')
    except Exception as e:
        flash(f'Error stopping VPS: {str(e)}', 'error')

    return redirect(url_for('admin_vps_detail', vps_id=vps_id))

@app.route('/admin/restart-vps/<int:vps_id>', methods=['POST'])
@admin_required
@limiter.limit(lambda: get_rate_limit('heavy'))
def admin_restart_vps(vps_id):
    vps, node = get_node_for_vps(vps_id)
    if not vps:
        flash('VPS not found', 'error')
        return redirect(url_for('admin_panel'))

    try:
        if node['is_local']:
            container = client.containers.get(vps['container_id'])
            container.restart()
        else:
            resp, code = call_node_api(node['node_url'], node['api_key'], f"/api/container/{vps['container_id']}/restart", method='POST')
            if code != 200 or resp.get('error'):
                raise Exception(resp.get('error', 'Failed on remote node'))

        conn = get_db()
        conn.execute('UPDATE vps SET status = ? WHERE id = ?', ('running', vps_id))
        conn.commit()
        conn.close()
        add_log('info', f'VPS restarted by admin: {vps["container_name"]}', 'vps')
        flash('VPS restarted successfully', 'success')
    except Exception as e:
        flash(f'Error restarting VPS: {str(e)}', 'error')

    return redirect(url_for('admin_vps_detail', vps_id=vps_id))

@app.route('/admin/vps/<int:vps_id>/reinstall', methods=['POST'])
@admin_required
@limiter.limit(lambda: get_rate_limit('heavy'))
def admin_reinstall_vps(vps_id):
    vps, node = get_node_for_vps(vps_id)
    if not vps:
        flash('VPS not found', 'error')
        return redirect(url_for('admin_all_vps'))

    os_type = request.form.get('os_type', vps['os_type'])

    image_map = {
        'ubuntu-22.04': 'vps-ubuntu:latest',
        'ubuntu-26.04': 'vps-ubuntu26:latest',
        'debian-12': 'vps-debian:latest',
        'debian-13': 'vps-debian13:latest'
    }
    image = image_map.get(os_type, 'vps-ubuntu:latest')

    try:
        if node['is_local']:
            try:
                container = client.containers.get(vps['container_id'])
                container.stop()
                container.remove()
            except:
                pass

            container = client.containers.run(
                image,
                detach=True,
                name=vps['container_name'],
                hostname=vps['container_name']
            )
            container_id = container.id
        else:
            try:
                call_node_api(node['node_url'], node['api_key'],
                    f"/api/container/{vps['container_id']}/delete", method='POST')
            except:
                pass

            resp, code = call_node_api(
                node['node_url'], node['api_key'],
                '/api/container/create',
                method='POST',
                data={'name': vps['container_name'], 'image': image,
                      'ram': vps['ram'], 'cpu': vps['cpu'], 'disk': vps['disk']}
            )
            if code != 200 or resp.get('error'):
                raise Exception(resp.get('error', 'Failed to create new container'))
            container_id = resp['container_id']

        conn = get_db()
        conn.execute('''UPDATE vps SET container_id = ?, os_type = ?,
                       status = ?, ssh_command = NULL WHERE id = ?''',
                    (container_id, os_type, 'created', vps_id))
        conn.commit()
        conn.close()

        add_log('warning', f'VPS reinstalled by admin: {vps["container_name"]} → {os_type}', 'vps')
        flash(f'VPS reinstalled with {os_type}', 'success')
    except Exception as e:
        flash(f'Error reinstalling VPS: {str(e)}', 'error')

    return redirect(url_for('admin_vps_detail', vps_id=vps_id))

@app.route('/vps/<int:vps_id>/reinstall', methods=['POST'])
@login_required
@limiter.limit(lambda: get_rate_limit('heavy'))
def reinstall_vps(vps_id):
    vps, node = get_node_for_vps(vps_id)
    if not vps or vps['user_id'] != session['user_id']:
        flash('VPS not found', 'error')
        return redirect(url_for('dashboard'))

    os_type = request.form.get('os_type', vps['os_type'])

    image_map = {
        'ubuntu-22.04': 'vps-ubuntu:latest',
        'ubuntu-26.04': 'vps-ubuntu26:latest',
        'debian-12': 'vps-debian:latest',
        'debian-13': 'vps-debian13:latest'
    }
    image = image_map.get(os_type, 'vps-ubuntu:latest')

    try:
        if node['is_local']:
            try:
                container = client.containers.get(vps['container_id'])
                container.stop()
                container.remove()
            except:
                pass

            container = client.containers.run(
                image,
                detach=True,
                name=vps['container_name'],
                hostname=vps['container_name']
            )
            container_id = container.id
        else:
            try:
                call_node_api(node['node_url'], node['api_key'],
                    f"/api/container/{vps['container_id']}/delete", method='POST')
            except:
                pass

            resp, code = call_node_api(
                node['node_url'], node['api_key'],
                '/api/container/create',
                method='POST',
                data={'name': vps['container_name'], 'image': image,
                      'ram': vps['ram'], 'cpu': vps['cpu'], 'disk': vps['disk']}
            )
            if code != 200 or resp.get('error'):
                raise Exception(resp.get('error', 'Failed to create new container'))
            container_id = resp['container_id']

        conn = get_db()
        conn.execute('''UPDATE vps SET container_id = ?, os_type = ?,
                       status = ?, ssh_command = NULL WHERE id = ?''',
                    (container_id, os_type, 'created', vps_id))
        conn.commit()
        conn.close()

        log_activity(session['user_id'], 'reinstall_vps', 'vps',
                    json.dumps({"name": vps['container_name'], "os": os_type}), request.remote_addr)
        add_log('warning', f'VPS reinstalled: {vps["container_name"]} → {os_type}', 'vps')
        flash(f'VPS reinstalled with {os_type}', 'success')
    except Exception as e:
        flash(f'Error reinstalling VPS: {str(e)}', 'error')

    return redirect(url_for('vps_detail', vps_id=vps_id))

@app.route('/admin/vps/<int:vps_id>')
@admin_required
def admin_vps_detail(vps_id):
    conn = get_db()
    vps = conn.execute('SELECT v.*, u.username FROM vps v JOIN users u ON v.user_id = u.id WHERE v.id = ?', (vps_id,)).fetchone()

    if not vps:
        flash('VPS not found', 'error')
        conn.close()
        return redirect(url_for('admin_all_vps'))

    backups = conn.execute('SELECT * FROM backups WHERE vps_id = ? ORDER BY created_at DESC', (vps_id,)).fetchall()
    shares = conn.execute('''
        SELECT s.*, u.username FROM vps_shares s
        JOIN users u ON s.shared_with = u.id
        WHERE s.vps_id = ?
    ''', (vps_id,)).fetchall()
    conn.close()

    container_status = 'unknown'
    if vps['container_id']:
        vps_data, node = get_node_for_vps(vps_id)
        if node and not node['is_local']:
            resp, code = call_node_api(node['node_url'], node['api_key'], f"/api/container/{vps['container_id']}/status")
            if code == 200:
                container_status = resp.get('state', 'unknown')
            else:
                container_status = 'not_found'
        else:
            try:
                container = client.containers.get(vps['container_id'])
                container_status = container.status
            except:
                container_status = 'not_found'

    return render_template('admin_vps_detail.html', vps=vps, container_status=container_status, backups=backups, shares=shares)

@app.route('/api/vps/<int:vps_id>/status')
@login_required
@limiter.limit(lambda: get_rate_limit('api'))
def api_vps_status(vps_id):
    vps, node = get_node_for_vps(vps_id)
    if not vps:
        return jsonify({'error': 'VPS not found'}), 404

    conn = get_db()
    is_shared = conn.execute('SELECT 1 FROM vps_shares WHERE vps_id = ? AND shared_with = ?',
                           (vps_id, session['user_id'])).fetchone()
    conn.close()
    if vps['user_id'] != session['user_id'] and not is_shared and not session.get('is_admin'):
        return jsonify({'error': 'VPS not found'}), 404

    if node and not node['is_local']:
        resp, code = call_node_api(node['node_url'], node['api_key'], f"/api/container/{vps['container_id']}/status")
        if code == 200:
            return jsonify({
                'status': resp.get('state', 'unknown'),
                'id': resp.get('id', ''),
                'name': vps['container_name']
            })
        else:
            return jsonify({'status': 'not_found', 'name': vps['container_name']})

    try:
        container = client.containers.get(vps['container_id'])
        return jsonify({
            'status': container.status,
            'id': container.id,
            'name': vps['container_name']
        })
    except:
        return jsonify({'status': 'not_found'})

@app.route('/ports')
@login_required
def port_forwarding():
    conn = get_db()
    forwards = conn.execute('''
        SELECT pf.*, v.container_name, v.status as vps_status
        FROM port_forwards pf
        JOIN vps v ON pf.vps_id = v.id
        WHERE pf.user_id = ?
        ORDER BY pf.created_at DESC
    ''', (session['user_id'],)).fetchall()
    user_vps = conn.execute('SELECT * FROM vps WHERE user_id = ? AND status = "running"',
                          (session['user_id'],)).fetchall()
    shared_vps = conn.execute('''
        SELECT v.* FROM vps v
        JOIN vps_shares s ON v.id = s.vps_id
        WHERE s.shared_with = ? AND v.status = 'running'
    ''', (session['user_id'],)).fetchall()
    user_vps = list(user_vps) + list(shared_vps)
    settings = get_settings()
    conn.close()

    allocated = settings['max_ports_per_user']
    used = len(forwards)
    available = allocated - used

    return render_template('ports.html', forwards=forwards, user_vps=user_vps,
                         allocated=allocated, used=used, available=available)

@app.route('/ports/create', methods=['POST'])
@login_required
def create_port_forward():
    vps_id = request.form.get('vps_id')
    local_port = request.form.get('local_port')

    if not all([vps_id, local_port]):
        flash('All fields are required', 'error')
        return redirect(url_for('port_forwarding'))

    conn = get_db()
    vps = conn.execute('SELECT * FROM vps WHERE id = ? AND (user_id = ? OR id IN (SELECT vps_id FROM vps_shares WHERE shared_with = ?))',
                      (vps_id, session['user_id'], session['user_id'])).fetchone()

    if not vps or vps['status'] != 'running':
        flash('VPS must be running', 'error')
        conn.close()
        return redirect(url_for('port_forwarding'))

    # Check port quota (IPv4 only)
    settings = get_settings()
    method = settings['port_forwarding_method'] if 'port_forwarding_method' in settings.keys() else 'serveo'

    if method == 'ipv4':
        user_port_count = conn.execute('SELECT COUNT(*) as c FROM port_forwards WHERE user_id = ?', (session['user_id'],)).fetchone()['c']
        if user_port_count >= settings['max_ports_per_user']:
            flash(f'Port quota reached ({settings["max_ports_per_user"]}). Delete some ports first.', 'error')
            conn.close()
            return redirect(url_for('port_forwarding'))

    try:
        vps_data, node = get_node_for_vps(vps_id)

        if method == 'ipv4':
            public_ipv4 = settings['public_ipv4'] if 'public_ipv4' in settings.keys() else ''
            if not public_ipv4:
                raise Exception('Public IPv4 address not configured in settings')

            external_port = get_random_free_port()

            if node['is_local']:
                container = client.containers.get(vps['container_id'])
                container_ip = get_container_ip(vps['container_id'])
                if not container_ip:
                    raise Exception('Could not determine container IP')
                pid = start_socat_local(public_ipv4, external_port, container_ip, local_port)
                public_url = f"http://{public_ipv4}:{external_port}"
                conn.execute('INSERT INTO port_forwards (user_id, vps_id, local_port, remote_port, serveo_url, method, socat_pid) VALUES (?, ?, ?, ?, ?, ?, ?)',
                            (session['user_id'], vps_id, local_port, external_port, public_url, 'ipv4', pid))
            else:
                container_ip_resp, _ = call_node_api(node['node_url'], node['api_key'],
                    f"/api/container/{vps['container_id']}/ip")
                container_ip = container_ip_resp.get('ip', '') if container_ip_resp else ''
                if not container_ip:
                    raise Exception('Could not determine container IP on remote node')
                resp, code = call_node_api(node['node_url'], node['api_key'],
                    "/api/socat/start",
                    method='POST',
                    data={'listen_ip': public_ipv4, 'port': external_port, 'container_ip': container_ip, 'container_port': int(local_port)})
                if code != 200 or resp.get('error'):
                    raise Exception(resp.get('error', 'Failed to start socat on remote node'))
                public_url = f"http://{public_ipv4}:{external_port}"
                conn.execute('INSERT INTO port_forwards (user_id, vps_id, local_port, remote_port, serveo_url, method, socat_pid) VALUES (?, ?, ?, ?, ?, ?, ?)',
                            (session['user_id'], vps_id, local_port, external_port, public_url, 'ipv4', resp.get('pid')))

            conn.commit()
            log_activity(session['user_id'], 'create_port_forward', 'port', json.dumps({
                "vps": vps['container_name'], "local": local_port, "url": public_url, "method": "ipv4"
            }), request.remote_addr)
            flash(f'Port forwarding created: {public_url}', 'success')
        else:
            serveo_cmd = f"ssh -o StrictHostKeyChecking=no -R 80:localhost:{local_port} serveo.net"

            if node['is_local']:
                container = client.containers.get(vps['container_id'])
                container.exec_run(f'bash -c "nohup {serveo_cmd} > /tmp/serveo_{local_port}.log 2>&1 &"', detach=True)
                import time
                log_output = ''
                for _ in range(10):
                    time.sleep(2)
                    log_result = container.exec_run(f"cat /tmp/serveo_{local_port}.log")
                    log_output = log_result.output.decode('utf-8')
                    if 'serveousercontent.com' in log_output or 'https://' in log_output:
                        break
            else:
                resp, code = call_node_api(node['node_url'], node['api_key'],
                    f"/api/container/{vps['container_id']}/exec",
                    method='POST',
                    data={'command': f'bash -c "nohup {serveo_cmd} > /tmp/serveo_{local_port}.log 2>&1 &"', 'detach': True})
                if code != 200 or resp.get('error'):
                    raise Exception(resp.get('error', 'Failed on remote node'))
                import time
                log_output = ''
                for _ in range(10):
                    time.sleep(2)
                    resp2, code2 = call_node_api(node['node_url'], node['api_key'],
                        f"/api/container/{vps['container_id']}/exec",
                        method='POST',
                        data={'command': f"cat /tmp/serveo_{local_port}.log"})
                    if code2 == 200:
                        log_output = resp2.get('output', '')
                    if 'serveousercontent.com' in log_output or 'https://' in log_output:
                        break

            serveo_url = None
            for line in log_output.split('\n'):
                clean = strip_ansi(line.strip())
                if 'serveousercontent.com' in clean or 'serveo.net' in clean:
                    import re
                    match = re.search(r'https?://\S+serveo\S+', clean)
                    if match:
                        serveo_url = match.group(0).rstrip('.')
                        break

            if not serveo_url:
                raise Exception('Serveo did not return a URL. The tunnel may have failed to start.')

            conn.execute('INSERT INTO port_forwards (user_id, vps_id, local_port, remote_port, serveo_url, method) VALUES (?, ?, ?, ?, ?, ?)',
                        (session['user_id'], vps_id, local_port, 80, serveo_url, 'serveo'))
            conn.commit()

            log_activity(session['user_id'], 'create_port_forward', 'port', json.dumps({
                "vps": vps['container_name'], "local": local_port, "url": serveo_url, "method": "serveo"
            }), request.remote_addr)
            flash(f'Port forwarding created: {serveo_url}', 'success')
    except Exception as e:
        flash(f'Error creating port forward: {str(e)}', 'error')
    finally:
        conn.close()

    return redirect(url_for('port_forwarding'))

@app.route('/ports/<int:port_id>/delete', methods=['POST'])
@login_required
def delete_port_forward(port_id):
    conn = get_db()
    forward = conn.execute('SELECT * FROM port_forwards WHERE id = ? AND (user_id = ? OR vps_id IN (SELECT vps_id FROM vps_shares WHERE shared_with = ?))',
                         (port_id, session['user_id'], session['user_id'])).fetchone()

    if forward:
        method = forward['method'] if 'method' in forward.keys() else 'serveo'
        if method == 'ipv4':
            socat_pid = forward['socat_pid'] if 'socat_pid' in forward.keys() else None
            external_port = forward['remote_port']
            vps_data, node = get_node_for_vps(forward['vps_id'])
            if node['is_local']:
                stop_socat_local(external_port, socat_pid)
            else:
                try:
                    call_node_api(node['node_url'], node['api_key'],
                        "/api/socat/stop", method='POST',
                        data={'port': external_port, 'pid': socat_pid})
                except:
                    pass

        conn.execute('DELETE FROM port_forwards WHERE id = ?', (port_id,))
        conn.commit()
        flash('Port forwarding rule deleted', 'success')

    conn.close()
    return redirect(url_for('port_forwarding'))

@app.route('/logs')
@login_required
def system_logs():
    conn = get_db()
    if session.get('is_admin'):
        logs = conn.execute('''
            SELECT al.*, u.username FROM activity_log al
            JOIN users u ON al.user_id = u.id
            ORDER BY al.created_at DESC LIMIT 500
        ''').fetchall()
    else:
        logs = conn.execute('''
            SELECT al.*, u.username FROM activity_log al
            JOIN users u ON al.user_id = u.id
            WHERE al.user_id = ?
            ORDER BY al.created_at DESC LIMIT 500
        ''', (session['user_id'],)).fetchall()
    conn.close()
    return render_template('logs.html', logs=logs, is_admin=session.get('is_admin', 0))

@app.route('/logs/clear', methods=['POST'])
@admin_required
def clear_logs():
    conn = get_db()
    conn.execute('DELETE FROM system_logs')
    conn.commit()
    conn.close()
    add_log('info', 'System logs cleared', 'system')
    flash('Logs cleared', 'success')
    return redirect(url_for('system_logs'))

@app.route('/notifications')
@login_required
def notifications():
    conn = get_db()
    logs = conn.execute('''
        SELECT al.*, u.username FROM activity_log al
        JOIN users u ON al.user_id = u.id
        WHERE al.user_id = ?
        ORDER BY al.created_at DESC LIMIT 50
    ''', (session['user_id'],)).fetchall()
    conn.close()
    return render_template('notifications.html', logs=logs)

@app.route('/admin/users')
@admin_required
def admin_users():
    conn = get_db()
    users = conn.execute('SELECT * FROM users ORDER BY created_at DESC').fetchall()
    conn.close()
    return render_template('users.html', users=users)

@app.route('/admin/promote/<int:user_id>', methods=['POST'])
@admin_required
def promote_user(user_id):
    conn = get_db()
    user = conn.execute('SELECT * FROM users WHERE id = ?', (user_id,)).fetchone()
    if not user:
        flash('User not found', 'error')
        conn.close()
        return redirect(url_for('admin_users'))
    if user['is_admin']:
        flash('User is already an admin', 'error')
        conn.close()
        return redirect(url_for('admin_users'))
    conn.execute('UPDATE users SET is_admin = 1, role = ? WHERE id = ?', ('admin', user_id))
    conn.commit()
    conn.close()
    log_activity(session['user_id'], 'promote_user', 'admin', json.dumps({"user": user['username']}), request.remote_addr)
    add_log('info', f'User promoted to admin: {user["username"]}', 'admin')
    flash(f'{user["username"]} is now an admin', 'success')
    return redirect(url_for('admin_users'))

@app.route('/admin/demote/<int:user_id>', methods=['POST'])
@admin_required
def demote_user(user_id):
    conn = get_db()
    user = conn.execute('SELECT * FROM users WHERE id = ?', (user_id,)).fetchone()
    if not user:
        flash('User not found', 'error')
        conn.close()
        return redirect(url_for('admin_users'))
    if user['id'] == session['user_id']:
        flash('Cannot demote yourself', 'error')
        conn.close()
        return redirect(url_for('admin_users'))
    if user['role'] == 'owner':
        flash('Cannot demote the owner', 'error')
        conn.close()
        return redirect(url_for('admin_users'))
    conn.execute('UPDATE users SET is_admin = 0, role = ? WHERE id = ?', ('user', user_id))
    conn.commit()
    conn.close()
    log_activity(session['user_id'], 'demote_user', 'admin', json.dumps({"user": user['username']}), request.remote_addr)
    add_log('info', f'Admin demoted: {user["username"]}', 'admin')
    flash(f'{user["username"]} is no longer an admin', 'success')
    return redirect(url_for('admin_users'))

@app.route('/admin/ban/<int:user_id>', methods=['POST'])
@admin_required
def ban_user(user_id):
    conn = get_db()
    user = conn.execute('SELECT * FROM users WHERE id = ?', (user_id,)).fetchone()
    if not user:
        flash('User not found', 'error')
        conn.close()
        return redirect(url_for('admin_users'))
    if user['is_admin']:
        flash('Cannot ban an admin', 'error')
        conn.close()
        return redirect(url_for('admin_users'))
    if user['id'] == session['user_id']:
        flash('Cannot ban yourself', 'error')
        conn.close()
        return redirect(url_for('admin_users'))
    conn.execute('UPDATE users SET is_banned = 1 WHERE id = ?', (user_id,))
    conn.commit()
    conn.close()
    log_activity(session['user_id'], 'ban_user', 'admin', json.dumps({"user": user['username']}), request.remote_addr)
    add_log('warning', f'User banned: {user["username"]}', 'admin')
    flash(f'{user["username"]} has been banned', 'success')
    return redirect(url_for('admin_users'))

@app.route('/admin/unban/<int:user_id>', methods=['POST'])
@admin_required
def unban_user(user_id):
    conn = get_db()
    user = conn.execute('SELECT * FROM users WHERE id = ?', (user_id,)).fetchone()
    if not user:
        flash('User not found', 'error')
        conn.close()
        return redirect(url_for('admin_users'))
    conn.execute('UPDATE users SET is_banned = 0 WHERE id = ?', (user_id,))
    conn.commit()
    conn.close()
    log_activity(session['user_id'], 'unban_user', 'admin', json.dumps({"user": user['username']}), request.remote_addr)
    add_log('info', f'User unbanned: {user["username"]}', 'admin')
    flash(f'{user["username"]} has been unbanned', 'success')
    return redirect(url_for('admin_users'))

@app.route('/admin/all-vps')
@admin_required
def admin_all_vps():
    conn = get_db()
    all_vps = conn.execute('SELECT v.*, u.username FROM vps v JOIN users u ON v.user_id = u.id ORDER BY v.created_at DESC').fetchall()
    conn.close()
    return render_template('all_vps.html', vps_list=all_vps)

@app.route('/os-icons')
@login_required
def os_icons():
    return render_template('os_icons.html')

@app.route('/api-docs')
@login_required
@admin_required
def api_docs():
    return render_template('api_docs.html')

@app.route('/system-info')
@login_required
def system_info():
    import platform
    cpu_percent = psutil.cpu_percent(interval=0.1)
    ram = psutil.virtual_memory()
    disk = psutil.disk_usage('/')
    info = {
        'platform': platform.platform(),
        'python_version': platform.python_version(),
        'hostname': platform.node(),
        'cpu_count': psutil.cpu_count(),
        'cpu_percent': cpu_percent,
        'ram_total': round(ram.total / (1024**3), 1),
        'ram_used': round(ram.used / (1024**3), 1),
        'ram_percent': ram.percent,
        'disk_total': round(disk.total / (1024**3), 1),
        'disk_used': round(disk.used / (1024**3), 1),
        'disk_percent': disk.percent,
        'docker_version': client.version()['Version']
    }
    return render_template('system_info.html', info=info)

@app.route('/nodes')
@admin_required
def node_management():
    conn = get_db()
    nodes = conn.execute('SELECT * FROM nodes ORDER BY is_local DESC, name ASC').fetchall()

    cpu = psutil.cpu_percent(interval=0.1)
    ram = psutil.virtual_memory().percent
    local_node = conn.execute('SELECT * FROM nodes WHERE is_local = 1').fetchone()
    if local_node:
        conn.execute('UPDATE nodes SET cpu_usage = ?, ram_usage = ? WHERE is_local = 1', (cpu, ram))
        total_vps = conn.execute('SELECT COUNT(*) as c FROM vps').fetchone()['c']
        conn.execute('UPDATE nodes SET vps_count = ? WHERE is_local = 1', (total_vps,))
        conn.commit()

    nodes = conn.execute('SELECT * FROM nodes ORDER BY is_local DESC, name ASC').fetchall()
    conn.close()
    return render_template('nodes.html', nodes=nodes, cpu=cpu, ram=ram)

@app.route('/nodes/add-local', methods=['POST'])
@admin_required
def add_local_node():
    conn = get_db()
    existing = conn.execute('SELECT * FROM nodes WHERE is_local = 1').fetchone()
    if existing:
        flash('Local node already exists', 'error')
        conn.close()
        return redirect(url_for('node_management'))

    import platform
    hostname = platform.node()
    conn.execute('INSERT INTO nodes (name, hostname, node_url, api_key, max_vps, is_local, status) VALUES (?, ?, ?, ?, ?, ?, ?)',
                ('Local', hostname, '', '', 500, 1, 'online'))
    conn.commit()
    conn.close()
    flash('Local node added', 'success')
    return redirect(url_for('node_management'))

@app.route('/nodes/add', methods=['POST'])
@admin_required
def add_node():
    name = request.form.get('name')
    hostname = request.form.get('hostname')
    node_url = request.form.get('node_url', '')
    api_key = request.form.get('api_key', '')
    max_vps = request.form.get('max_vps', 500)

    if not name or not hostname:
        flash('Name and hostname are required', 'error')
        return redirect(url_for('node_management'))

    # Test connection for remote nodes
    if node_url:
        resp, code = call_node_api(node_url, api_key, '/api/health')
        if code != 200 or resp.get('error'):
            flash(f'Cannot connect to node: {resp.get("error", "Connection failed")}', 'error')
            return redirect(url_for('node_management'))

    conn = get_db()
    conn.execute('INSERT INTO nodes (name, hostname, node_url, api_key, max_vps, is_local) VALUES (?, ?, ?, ?, ?, 0)',
                (name, hostname, node_url, api_key, max_vps))
    conn.commit()
    conn.close()
    flash('Node added successfully', 'success')
    return redirect(url_for('node_management'))

@app.route('/nodes/delete/<int:node_id>', methods=['POST'])
@admin_required
def delete_node(node_id):
    conn = get_db()
    node = conn.execute('SELECT * FROM nodes WHERE id = ?', (node_id,)).fetchone()
    if not node:
        flash('Node not found', 'error')
        conn.close()
        return redirect(url_for('node_management'))
    if node['is_local']:
        flash('Cannot delete local node', 'error')
        conn.close()
        return redirect(url_for('node_management'))

    # Check if node has VPS
    vps_count = conn.execute('SELECT COUNT(*) as c FROM vps WHERE node_id = ?', (node_id,)).fetchone()['c']
    if vps_count > 0:
        flash('Node still has VPS. Delete them first.', 'error')
        conn.close()
        return redirect(url_for('node_management'))

    conn.execute('DELETE FROM nodes WHERE id = ?', (node_id,))
    conn.commit()
    conn.close()
    flash('Node deleted', 'success')
    return redirect(url_for('node_management'))

@app.route('/settings', methods=['GET', 'POST'])
@admin_required
def panel_settings():
    conn = get_db()
    settings = get_settings()

    if request.method == 'POST':
        site_name = request.form.get('site_name', settings['site_name'])
        site_description = request.form.get('site_description', settings['site_description'])
        footer_text = request.form.get('footer_text', settings['footer_text'])
        timezone = request.form.get('timezone', settings['timezone'])
        registration_enabled = 1 if request.form.get('registration_enabled') else 0
        cpu_threshold = request.form.get('cpu_threshold', 90)
        ram_threshold = request.form.get('ram_threshold', 90)
        max_vps = request.form.get('max_vps_per_user', 5)
        max_ports = request.form.get('max_ports_per_user', 20)
        rate_limit_auth = request.form.get('rate_limit_auth', 10)
        rate_limit_api = request.form.get('rate_limit_api', 60)
        rate_limit_heavy = request.form.get('rate_limit_heavy', 5)
        port_forwarding_method = request.form.get('port_forwarding_method', 'serveo')
        public_ipv4 = request.form.get('public_ipv4', '')
        default_vps_days = request.form.get('default_vps_days', 0)

        icon_path = settings['icon_path'] if 'icon_path' in settings.keys() else ''

        if request.form.get('remove_icon'):
            if icon_path and icon_path.startswith('/static/uploads/'):
                import os
                old_file = os.path.join(app.root_path, icon_path.lstrip('/'))
                if os.path.exists(old_file):
                    try:
                        os.remove(old_file)
                    except:
                        pass
            icon_path = ''

        icon_file = request.files.get('icon_file')
        if icon_file and icon_file.filename:
            import os
            allowed_exts = {'.png', '.gif'}
            ext = os.path.splitext(icon_file.filename.lower())[1]
            if ext not in allowed_exts:
                flash('Only PNG and GIF files are allowed', 'error')
                conn.close()
                return redirect(url_for('panel_settings'))
            
            import uuid
            filename = f"icon_{uuid.uuid4().hex[:12]}{ext}"
            filepath = os.path.join(app.root_path, 'static', 'uploads', filename)
            icon_file.save(filepath)
            
            if icon_path and icon_path.startswith('/static/uploads/'):
                old_file = os.path.join(app.root_path, icon_path.lstrip('/'))
                if os.path.exists(old_file):
                    try:
                        os.remove(old_file)
                    except:
                        pass
            
            icon_path = f'/static/uploads/{filename}'

        conn.execute('''UPDATE settings SET site_name = ?, site_description = ?, footer_text = ?,
                       timezone = ?, registration_enabled = ?, cpu_threshold = ?, ram_threshold = ?,
                       max_vps_per_user = ?, max_ports_per_user = ?, icon_path = ?,
                       rate_limit_auth = ?, rate_limit_api = ?, rate_limit_heavy = ?,
                       port_forwarding_method = ?, public_ipv4 = ?, default_vps_days = ? WHERE id = ?''',
                    (site_name, site_description, footer_text, timezone, registration_enabled,
                     cpu_threshold, ram_threshold, max_vps, max_ports, icon_path,
                     rate_limit_auth, rate_limit_api, rate_limit_heavy,
                     port_forwarding_method, public_ipv4, default_vps_days, settings['id']))
        conn.commit()
        add_log('info', 'Panel settings updated', 'settings')
        flash('Settings saved successfully', 'success')

    conn.close()
    return render_template('settings.html', settings=get_settings())

@app.route('/api/favicon')
def get_favicon():
    settings = get_settings()
    icon_path = settings['icon_path'] if 'icon_path' in settings.keys() else ''
    if icon_path:
        return jsonify({'icon': icon_path})
    return jsonify({'icon': ''})

@app.route('/api/system-stats')
@login_required
@limiter.limit(lambda: get_rate_limit('api'))
def system_stats():
    cpu = psutil.cpu_percent(interval=0.1)
    ram = psutil.virtual_memory()
    disk = psutil.disk_usage('/')

    return jsonify({
        'cpu_percent': cpu,
        'ram_percent': ram.percent,
        'ram_used': round(ram.used / (1024**3), 1),
        'ram_total': round(ram.total / (1024**3), 1),
        'disk_percent': disk.percent,
        'disk_used': round(disk.used / (1024**3), 1),
        'disk_total': round(disk.total / (1024**3), 1)
    })

@app.route('/api/vps/<int:vps_id>/stats')
@login_required
@limiter.limit(lambda: get_rate_limit('api'))
def vps_stats(vps_id):
    vps, node = get_node_for_vps(vps_id)
    if not vps:
        return jsonify({'error': 'VPS not found'}), 404

    conn = get_db()
    is_shared = conn.execute('SELECT 1 FROM vps_shares WHERE vps_id = ? AND shared_with = ?',
                           (vps_id, session['user_id'])).fetchone()
    conn.close()
    if vps['user_id'] != session['user_id'] and not is_shared and not session.get('is_admin'):
        return jsonify({'error': 'VPS not found'}), 404

    if node and not node['is_local']:
        resp, code = call_node_api(node['node_url'], node['api_key'], f"/api/container/{vps['container_id']}/stats")
        if code == 200:
            return jsonify(resp)
        else:
            return jsonify({'error': resp.get('error', 'Failed to get stats')}), 500

    try:
        container = client.containers.get(vps['container_id'])
        stats = container.stats(stream=False)

        cpu_delta = stats['cpu_stats']['cpu_usage']['total_usage'] - stats['precpu_stats']['cpu_usage']['total_usage']
        system_delta = stats['cpu_stats']['system_cpu_usage'] - stats['precpu_stats']['system_cpu_usage']
        num_cpus = stats['cpu_stats']['online_cpus']
        cpu_percent = (cpu_delta / system_delta) * num_cpus * 100.0 if system_delta > 0 else 0

        memory_usage = stats['memory_stats']['usage']
        memory_limit = stats['memory_stats']['limit']
        memory_percent = (memory_usage / memory_limit) * 100.0

        networks = stats.get('networks', {})
        net_rx = sum(v.get('rx_bytes', 0) for v in networks.values())
        net_tx = sum(v.get('tx_bytes', 0) for v in networks.values())

        pids = stats.get('pids_stats', {}).get('current', 0)

        return jsonify({
            'cpu_percent': round(cpu_percent, 1),
            'memory_percent': round(memory_percent, 1),
            'memory_used': round(memory_usage / (1024**2), 1),
            'memory_total': round(memory_limit / (1024**2), 1),
            'net_rx': net_rx,
            'net_tx': net_tx,
            'pids': pids
        })
    except Exception as e:
        return jsonify({'error': str(e)}), 500

# ─── Local Node API (admin only, for direct Docker management) ───
def admin_api_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        api_key = request.headers.get('X-API-Key')
        if not api_key:
            return jsonify({'error': 'Missing API key'}), 401
        conn = get_db()
        admin = conn.execute('SELECT * FROM users WHERE is_admin = 1 AND api_key = ?', (api_key,)).fetchone()
        conn.close()
        if not admin:
            return jsonify({'error': 'Invalid API key'}), 401
        return f(*args, **kwargs)
    return decorated

@app.route('/local/api/health')
@admin_api_required
def local_api_health():
    try:
        client.ping()
        return jsonify({'status': 'ok', 'docker': 'running'})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/local/api/info')
@admin_api_required
def local_api_info():
    import platform
    cpu = psutil.cpu_percent(interval=0.1)
    ram = psutil.virtual_memory()
    disk = psutil.disk_usage('/')
    return jsonify({
        'cpu_percent': cpu,
        'ram_used': round(ram.used / (1024**3), 1),
        'ram_total': round(ram.total / (1024**3), 1),
        'disk_used': round(disk.used / (1024**3), 1),
        'disk_total': round(disk.total / (1024**3), 1),
        'docker_version': client.version().get('Version', 'unknown'),
        'hostname': platform.node(),
        'platform': platform.platform()
    })

@app.route('/local/api/containers')
@admin_api_required
def local_api_containers():
    containers = client.containers.list(all=True)
    result = []
    for c in containers:
        result.append({
            'id': c.id,
            'name': c.name,
            'status': c.status,
            'image': c.image.tags[0] if c.image.tags else str(c.image.id)[:12]
        })
    return jsonify({'containers': result})

@app.route('/local/api/container/create', methods=['POST'])
@admin_api_required
def local_api_container_create():
    data = request.get_json()
    name = data.get('name', '')
    image = data.get('image', 'vps-ubuntu:latest')
    ram = data.get('ram', '2GB')
    cpu = data.get('cpu', '1 vCPU')
    if not name:
        return jsonify({'error': 'Name required'}), 400
    try:
        mem_limit = ram
        nano_cpus = int(cpu.split()[0]) * 10**9
        container = client.containers.run(
            image, detach=True, name=name, hostname=name,
            command='sleep infinity', mem_limit=mem_limit, nano_cpus=nano_cpus
        )
        return jsonify({'status': 'ok', 'container_id': container.id, 'name': name})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/local/api/container/<container_id>/start', methods=['POST'])
@admin_api_required
def local_api_container_start(container_id):
    try:
        c = client.containers.get(container_id)
        c.start()
        return jsonify({'status': 'ok'})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/local/api/container/<container_id>/stop', methods=['POST'])
@admin_api_required
def local_api_container_stop(container_id):
    try:
        c = client.containers.get(container_id)
        c.stop()
        return jsonify({'status': 'ok'})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/local/api/container/<container_id>/restart', methods=['POST'])
@admin_api_required
def local_api_container_restart(container_id):
    try:
        c = client.containers.get(container_id)
        c.restart()
        return jsonify({'status': 'ok'})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/local/api/container/<container_id>/delete', methods=['POST'])
@admin_api_required
def local_api_container_delete(container_id):
    try:
        c = client.containers.get(container_id)
        c.stop(timeout=5)
        c.remove()
        return jsonify({'status': 'ok'})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/local/api/container/<container_id>/status')
@admin_api_required
def local_api_container_status(container_id):
    try:
        c = client.containers.get(container_id)
        return jsonify({'state': c.status, 'id': c.id, 'name': c.name})
    except docker.errors.NotFound:
        return jsonify({'error': 'Container not found'}), 404
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/local/api/container/<container_id>/stats')
@admin_api_required
def local_api_container_stats(container_id):
    try:
        c = client.containers.get(container_id)
        stats = c.stats(stream=False)
        cpu_delta = stats['cpu_stats']['cpu_usage']['total_usage'] - stats['precpu_stats']['cpu_usage']['total_usage']
        system_delta = stats['cpu_stats']['system_cpu_usage'] - stats['precpu_stats']['system_cpu_usage']
        num_cpus = stats['cpu_stats']['online_cpus']
        cpu_percent = (cpu_delta / system_delta) * num_cpus * 100.0 if system_delta > 0 else 0
        mem = stats['memory_stats']
        networks = stats.get('networks', {})
        return jsonify({
            'cpu_percent': round(cpu_percent, 1),
            'memory_used': mem.get('usage', 0),
            'memory_limit': mem.get('limit', 0),
            'memory_percent': round((mem.get('usage', 0) / mem.get('limit', 1)) * 100, 1),
            'net_rx': sum(v.get('rx_bytes', 0) for v in networks.values()),
            'net_tx': sum(v.get('tx_bytes', 0) for v in networks.values()),
            'pids': stats.get('pids_stats', {}).get('current', 0)
        })
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/local/api/container/<container_id>/regen-ssh', methods=['POST'])
@admin_api_required
def local_api_container_regen_ssh(container_id):
    try:
        c = client.containers.get(container_id)
        c.restart()
        link = None
        import time as _time
        for _ in range(20):
            _time.sleep(1)
            logs = c.logs().decode('utf-8', errors='ignore')
            cleaned = strip_ansi(logs)
            for line in cleaned.splitlines():
                if 'sshx.io' in line:
                    match = re.search(r'https://sshx\.io/s/[a-zA-Z0-9]+', line)
                    if match:
                        link = match.group(0)
                        break
            if link:
                break
        return jsonify({'status': 'ok', 'link': link or ''})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/local/api/container/<container_id>/exec', methods=['POST'])
@admin_api_required
def local_api_container_exec(container_id):
    data = request.get_json()
    command = data.get('command', 'echo hello')
    try:
        c = client.containers.get(container_id)
        exit_code, output = c.exec_run(command)
        return jsonify({'output': output.decode('utf-8', errors='ignore'), 'exit_code': exit_code})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/local/api/container/<container_id>/ip')
@admin_api_required
def local_api_container_ip(container_id):
    try:
        c = client.containers.get(container_id)
        ip = None
        for net in c.attrs['NetworkSettings']['Networks'].values():
            if net.get('IPAddress'):
                ip = net['IPAddress']
                break
        return jsonify({'ip': ip or ''})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/local/api/socat/start', methods=['POST'])
@admin_api_required
def local_api_socat_start():
    data = request.get_json()
    container_ip = data.get('container_ip')
    local_port = data.get('local_port')
    external_port = data.get('external_port')
    if not all([container_ip, local_port, external_port]):
        return jsonify({'error': 'Missing parameters'}), 400
    try:
        import subprocess
        proc = subprocess.Popen(
            ['socat', f'TCP-LISTEN:{external_port},bind=0.0.0.0,reuseaddr,fork', f'TCP:{container_ip}:{local_port}'],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
        )
        return jsonify({'status': 'ok', 'socat_pid': proc.pid})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/local/api/socat/stop', methods=['POST'])
@admin_api_required
def local_api_socat_stop():
    data = request.get_json()
    socat_pid = data.get('socat_pid')
    if not socat_pid:
        return jsonify({'error': 'Missing socat_pid'}), 400
    try:
        os.kill(int(socat_pid), 9)
        return jsonify({'status': 'ok'})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/local/api/image/<image_tag>/export')
@admin_api_required
def local_api_image_export(image_tag):
    try:
        image = client.images.get(image_tag)
        temp = tempfile.NamedTemporaryFile(delete=False, suffix='.tar')
        temp.close()
        with open(temp.name, 'wb') as f:
            for chunk in image.save():
                f.write(chunk)
        size = os.path.getsize(temp.name)
        def generate():
            with open(temp.name, 'rb') as f:
                while True:
                    chunk = f.read(65536)
                    if not chunk:
                        break
                    yield chunk
            os.unlink(temp.name)
        return Response(generate(), mimetype='application/x-tar',
                       headers={'Content-Disposition': f'attachment; filename={image_tag}.tar',
                                'Content-Length': str(size)})
    except docker.errors.NotFound:
        return jsonify({'error': 'Image not found'}), 404
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/local/api/image/import', methods=['POST'])
@admin_api_required
def local_api_image_import():
    try:
        if 'file' not in request.files:
            return jsonify({'error': 'No file uploaded'}), 400
        f = request.files['file']
        image_tag = request.form.get('tag', f'imported-{int(time.time())}')
        data = f.read()
        images = client.images.load(data)
        if images:
            images[0].tag(image_tag)
            return jsonify({'status': 'ok', 'image_tag': image_tag})
        return jsonify({'error': 'Failed to import image'}), 400
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/local/api/container/<container_id>/files', methods=['POST'])
@admin_api_required
def local_api_files(container_id):
    try:
        data = request.get_json()
        path = data.get('path', '/')
        container = client.containers.get(container_id)
        exit_code, output = container.exec_run(f'ls -la {path}', user='root')
        files = []
        if exit_code == 0:
            for line in output.decode().strip().split('\n')[1:]:
                parts = line.split(None, 8)
                if len(parts) >= 9:
                    files.append({'name': parts[8], 'is_dir': parts[0].startswith('d'), 'size': parts[4], 'permissions': parts[0]})
        return jsonify({'files': files})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/local/api/container/<container_id>/file_read', methods=['POST'])
@admin_api_required
def local_api_file_read(container_id):
    try:
        data = request.get_json()
        path = data.get('path', '')
        container = client.containers.get(container_id)
        exit_code, output = container.exec_run(f'cat {path}', user='root')
        return jsonify({'content': output.decode(errors='replace'), 'success': exit_code == 0})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/local/api/container/<container_id>/file_write', methods=['POST'])
@admin_api_required
def local_api_file_write(container_id):
    try:
        data = request.get_json()
        path = data.get('path', '')
        content = data.get('content', '')
        container = client.containers.get(container_id)
        cmd = "cat > {} << 'VPSMANAGER_EOF'\n{}\nVPSMANAGER_EOF".format(path, content)
        escaped_cmd = cmd.replace('"', '\\"')
        exit_code, _ = container.exec_run(f"bash -c \"{escaped_cmd}\"", user='root')
        return jsonify({'success': exit_code == 0})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/local/api/container/<container_id>/files/delete', methods=['POST'])
@admin_api_required
def local_api_file_delete(container_id):
    try:
        data = request.get_json()
        path = data.get('path', '')
        container = client.containers.get(container_id)
        exit_code, _ = container.exec_run(f'rm -rf {path}', user='root')
        return jsonify({'success': exit_code == 0})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/local/api/container/<container_id>/files/mkdir', methods=['POST'])
@admin_api_required
def local_api_file_mkdir(container_id):
    try:
        data = request.get_json()
        path = data.get('path', '')
        container = client.containers.get(container_id)
        exit_code, _ = container.exec_run(f'mkdir -p {path}', user='root')
        return jsonify({'success': exit_code == 0})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/local/api/container/<container_id>/top')
@admin_api_required
def local_api_top(container_id):
    try:
        container = client.containers.get(container_id)
        exit_code, output = container.exec_run('ps aux --sort=-%cpu', user='root')
        processes = []
        if exit_code == 0:
            for line in output.decode().strip().split('\n')[1:]:
                parts = line.split(None, 10)
                if len(parts) >= 11:
                    processes.append({
                        'pid': parts[1], 'user': parts[0], 'cpu': parts[2],
                        'mem': parts[3], 'command': parts[10]
                    })
        return jsonify({'processes': processes})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

@app.route('/local/api/container/<container_id>/processes/kill', methods=['POST'])
@admin_api_required
def local_api_kill_process(container_id):
    try:
        data = request.get_json()
        pid = data.get('pid', '')
        container = client.containers.get(container_id)
        exit_code, _ = container.exec_run(f'kill -9 {pid}', user='root')
        return jsonify({'success': exit_code == 0})
    except Exception as e:
        return jsonify({'error': str(e)}), 500

# ─── Background thread: check VPS expirations ───
def check_expirations():
    import threading
    while True:
        time.sleep(3600)
        try:
            with app.app_context():
                conn = get_db()
                now = datetime.now().strftime('%Y-%m-%d %H:%M:%S')

                # Mark expired VPS but keep running for 24h grace
                expired_running = conn.execute(
                    "SELECT * FROM vps WHERE expires_at IS NOT NULL AND expires_at < ? AND status = 'running'",
                    (now,)
                ).fetchall()
                for v in expired_running:
                    try:
                        conn.execute("UPDATE vps SET status = 'expired', expires_at = datetime(?, '+1 day') WHERE id = ?",
                                    (now, v['id']))
                        add_log('warning', f'VPS expired, grace period started: {v["container_name"]}', 'vps')
                    except:
                        pass

                # Delete after 24h grace period
                grace_over = conn.execute(
                    "SELECT * FROM vps WHERE expires_at IS NOT NULL AND expires_at < ? AND status = 'expired'",
                    (now,)
                ).fetchall()
                for v in grace_over:
                    try:
                        vps_data, node = get_node_for_vps(v['id'])
                        if node['is_local']:
                            container = client.containers.get(v['container_id'])
                            container.stop(timeout=5)
                            container.remove()
                        else:
                            call_node_api(node['node_url'], node['api_key'],
                                f"/api/container/{v['container_id']}/delete", method='POST')
                        conn.execute('DELETE FROM port_forwards WHERE vps_id = ?', (v['id'],))
                        conn.execute('DELETE FROM backups WHERE vps_id = ?', (v['id'],))
                        conn.execute('DELETE FROM vps WHERE id = ?', (v['id'],))
                        add_log('warning', f'VPS deleted after grace period: {v["container_name"]}', 'vps')
                    except:
                        conn.execute('DELETE FROM port_forwards WHERE vps_id = ?', (v['id'],))
                        conn.execute('DELETE FROM backups WHERE vps_id = ?', (v['id'],))
                        conn.execute('DELETE FROM vps WHERE id = ?', (v['id'],))

                conn.commit()
                conn.close()
        except:
            pass

# ─── Backup routes (User) ───
@app.route('/vps/<int:vps_id>/backup', methods=['POST'])
@login_required
def create_backup(vps_id):
    vps, node = get_node_for_vps(vps_id)
    if not vps or vps['user_id'] != session['user_id']:
        flash('VPS not found', 'error')
        return redirect(url_for('dashboard'))

    max_backups = vps['max_backups'] if 'max_backups' in vps.keys() else 0
    if max_backups <= 0:
        flash('Backups are not enabled for this VPS', 'error')
        return redirect(url_for('vps_detail', vps_id=vps_id))

    conn = get_db()
    current_count = conn.execute('SELECT COUNT(*) as c FROM backups WHERE vps_id = ?', (vps_id,)).fetchone()['c']
    if current_count >= max_backups:
        flash(f'Backup limit reached ({max_backups}). Delete some backups first.', 'error')
        conn.close()
        return redirect(url_for('vps_detail', vps_id=vps_id))

    backup_name = request.form.get('name', f'backup-{int(time.time())}')

    try:
        if node['is_local']:
            container = client.containers.get(vps['container_id'])
            image_tag = f"backup-{vps['container_name']}-{int(time.time())}"
            image = container.commit(repository=image_tag)
            size_mb = round(image.attrs.get('Size', 0) / (1024 * 1024), 1) if image.attrs.get('Size') else 0
        else:
            resp, code = call_node_api(node['node_url'], node['api_key'],
                f"/api/container/{vps['container_id']}/backup",
                method='POST', data={'name': backup_name})
            if code != 200 or resp.get('error'):
                raise Exception(resp.get('error', 'Failed on remote node'))
            image_tag = resp.get('image_tag', '')
            size_mb = resp.get('size_mb', 0)

        conn.execute('INSERT INTO backups (vps_id, user_id, name, docker_image, size_mb) VALUES (?, ?, ?, ?, ?)',
                    (vps_id, session['user_id'], backup_name, image_tag, size_mb))
        conn.commit()
        log_activity(session['user_id'], 'create_backup', 'vps', json.dumps({"vps": vps['container_name'], "backup": backup_name}), request.remote_addr)
        flash(f'Backup created: {backup_name}', 'success')
    except Exception as e:
        flash(f'Error creating backup: {str(e)}', 'error')
    finally:
        conn.close()

    return redirect(url_for('vps_detail', vps_id=vps_id))

@app.route('/vps/<int:vps_id>/backup/<int:backup_id>/restore', methods=['POST'])
@login_required
def restore_backup(vps_id, backup_id):
    vps, node = get_node_for_vps(vps_id)
    if not vps or vps['user_id'] != session['user_id']:
        flash('VPS not found', 'error')
        return redirect(url_for('dashboard'))

    conn = get_db()
    backup = conn.execute('SELECT * FROM backups WHERE id = ? AND vps_id = ?', (backup_id, vps_id)).fetchone()
    if not backup:
        flash('Backup not found', 'error')
        conn.close()
        return redirect(url_for('vps_detail', vps_id=vps_id))

    backup_image = backup['docker_image']
    backup_name = backup['name']
    container_id = vps['container_id']
    container_name = vps['container_name']
    conn.close()

    try:
        if node['is_local']:
            old_container = client.containers.get(container_id)
            old_status = old_container.status
            if old_status == 'running':
                old_container.stop(timeout=5)
            old_container.remove()

            new_container = client.containers.run(
                backup_image,
                detach=True,
                name=container_name,
                hostname=container_name,
                command='sleep infinity'
            )
            conn = get_db()
            conn.execute('UPDATE vps SET container_id = ?, status = ? WHERE id = ?',
                        (new_container.id, 'running' if old_status == 'running' else 'stopped', vps_id))
            conn.commit()
            conn.close()
        else:
            resp, code = call_node_api(node['node_url'], node['api_key'],
                f"/api/container/{container_id}/restore",
                method='POST', data={'image': backup_image})
            if code != 200 or resp.get('error'):
                raise Exception(resp.get('error', 'Failed on remote node'))

        log_activity(session['user_id'], 'restore_backup', 'vps', json.dumps({"vps": container_name, "backup": backup_name}), request.remote_addr)
        flash(f'VPS restored from: {backup_name}', 'success')
    except Exception as e:
        flash(f'Error restoring backup: {str(e)}', 'error')

    return redirect(url_for('vps_detail', vps_id=vps_id))

@app.route('/vps/<int:vps_id>/backup/<int:backup_id>/delete', methods=['POST'])
@login_required
def delete_backup(vps_id, backup_id):
    vps, node = get_node_for_vps(vps_id)
    if not vps or vps['user_id'] != session['user_id']:
        flash('VPS not found', 'error')
        return redirect(url_for('dashboard'))

    conn = get_db()
    backup = conn.execute('SELECT * FROM backups WHERE id = ? AND vps_id = ?', (backup_id, vps_id)).fetchone()
    if not backup:
        flash('Backup not found', 'error')
        conn.close()
        return redirect(url_for('vps_detail', vps_id=vps_id))

    try:
        if node['is_local']:
            try:
                client.images.remove(backup['docker_image'], force=True)
            except:
                pass
        else:
            try:
                call_node_api(node['node_url'], node['api_key'],
                    f"/api/image/{backup['docker_image']}/delete", method='POST')
            except:
                pass

        conn.execute('DELETE FROM backups WHERE id = ?', (backup_id,))
        conn.commit()
        flash(f'Backup deleted: {backup["name"]}', 'success')
    except Exception as e:
        flash(f'Error deleting backup: {str(e)}', 'error')
    finally:
        conn.close()

    return redirect(url_for('vps_detail', vps_id=vps_id))

@app.route('/vps/<int:vps_id>/backup/<int:backup_id>/download')
@login_required
def download_backup(vps_id, backup_id):
    vps, node = get_node_for_vps(vps_id)
    if not vps or vps['user_id'] != session['user_id']:
        flash('VPS not found', 'error')
        return redirect(url_for('dashboard'))

    conn = get_db()
    backup = conn.execute('SELECT * FROM backups WHERE id = ? AND vps_id = ?', (backup_id, vps_id)).fetchone()
    conn.close()
    if not backup:
        flash('Backup not found', 'error')
        return redirect(url_for('vps_detail', vps_id=vps_id))

    image_tag = backup['docker_image']
    backup_name = backup['name']

    try:
        if node['is_local']:
            image = client.images.get(image_tag)
            temp = tempfile.NamedTemporaryFile(delete=False, suffix='.tar')
            temp.close()
            with open(temp.name, 'wb') as f:
                for chunk in image.save():
                    f.write(chunk)
            size = os.path.getsize(temp.name)
            def generate():
                with open(temp.name, 'rb') as f:
                    while True:
                        chunk = f.read(65536)
                        if not chunk:
                            break
                        yield chunk
                os.unlink(temp.name)
            return Response(generate(), mimetype='application/x-tar',
                           headers={'Content-Disposition': f'attachment; filename={backup_name}.tar',
                                    'Content-Length': str(size)})
        else:
            resp, code = call_node_api(node['node_url'], node['api_key'],
                f"/api/image/{image_tag}/export", stream=True)
            if code != 200:
                raise Exception('Failed to export on remote node')
            def generate_remote():
                for chunk in resp.iter_content(chunk_size=65536):
                    yield chunk
            return Response(generate_remote(), mimetype='application/x-tar',
                           headers={'Content-Disposition': f'attachment; filename={backup_name}.tar'})
    except Exception as e:
        flash(f'Error downloading backup: {str(e)}', 'error')
        return redirect(url_for('vps_detail', vps_id=vps_id))

@app.route('/vps/<int:vps_id>/backup/upload', methods=['POST'])
@login_required
def upload_restore_backup(vps_id):
    vps, node = get_node_for_vps(vps_id)
    if not vps or vps['user_id'] != session['user_id']:
        flash('VPS not found', 'error')
        return redirect(url_for('dashboard'))

    if 'backup_file' not in request.files:
        flash('No file selected', 'error')
        return redirect(url_for('vps_detail', vps_id=vps_id))

    f = request.files['backup_file']
    if not f.filename.endswith('.tar'):
        flash('Invalid file type. Only .tar backup files are supported.', 'error')
        return redirect(url_for('vps_detail', vps_id=vps_id))

    backup_name = request.form.get('name', f'upload-{int(time.time())}')
    container_id = vps['container_id']
    container_name = vps['container_name']

    try:
        if node['is_local']:
            data = f.read()
            images = client.images.load(data)
            if not images:
                raise Exception('Failed to import image from file')
            imported = images[0]
            image_tag = f"upload-{container_name}-{int(time.time())}"
            imported.tag(image_tag)

            old_container = client.containers.get(container_id)
            old_status = old_container.status
            if old_status == 'running':
                old_container.stop(timeout=5)
            old_container.remove()

            new_container = client.containers.run(
                image_tag, detach=True, name=container_name,
                hostname=container_name, command='sleep infinity'
            )
            conn = get_db()
            size_mb = round(len(data) / (1024 * 1024), 1)
            conn.execute('INSERT INTO backups (vps_id, user_id, name, docker_image, size_mb) VALUES (?, ?, ?, ?, ?)',
                        (vps_id, session['user_id'], backup_name, image_tag, size_mb))
            conn.execute('UPDATE vps SET container_id = ?, status = ? WHERE id = ?',
                        (new_container.id, 'running' if old_status == 'running' else 'stopped', vps_id))
            conn.commit()
            conn.close()
        else:
            image_tag = f"upload-{container_name}-{int(time.time())}"
            resp, code = call_node_api(node['node_url'], node['api_key'],
                "/api/image/import", method='POST',
                files={'file': (f.filename, f.stream, 'application/x-tar')},
                data={'tag': image_tag})
            if code != 200 or resp.get('error'):
                raise Exception(resp.get('error', 'Failed to import on remote node'))

            resp2, code2 = call_node_api(node['node_url'], node['api_key'],
                f"/api/container/{container_id}/restore",
                method='POST', data={'image': image_tag})
            if code2 != 200 or resp2.get('error'):
                raise Exception(resp2.get('error', 'Failed to restore on remote node'))

            conn = get_db()
            size_mb = round(f.content_length / (1024 * 1024), 1) if f.content_length else 0
            conn.execute('INSERT INTO backups (vps_id, user_id, name, docker_image, size_mb) VALUES (?, ?, ?, ?, ?)',
                        (vps_id, session['user_id'], backup_name, image_tag, size_mb))
            conn.commit()
            conn.close()

        log_activity(session['user_id'], 'upload_restore_backup', 'vps',
                    json.dumps({"vps": container_name, "backup": backup_name}), request.remote_addr)
        flash(f'Backup uploaded and VPS restored: {backup_name}', 'success')
    except Exception as e:
        flash(f'Error uploading backup: {str(e)}', 'error')

    return redirect(url_for('vps_detail', vps_id=vps_id))

# ─── Backup routes (Admin) ───
@app.route('/admin/vps/<int:vps_id>/backup', methods=['POST'])
@admin_required
def admin_create_backup(vps_id):
    conn = get_db()
    vps = conn.execute('SELECT * FROM vps WHERE id = ?', (vps_id,)).fetchone()
    if not vps:
        flash('VPS not found', 'error')
        conn.close()
        return redirect(url_for('admin_all_vps'))

    max_backups = vps['max_backups'] if 'max_backups' in vps.keys() else 0
    current_count = conn.execute('SELECT COUNT(*) as c FROM backups WHERE vps_id = ?', (vps_id,)).fetchone()['c']
    if max_backups > 0 and current_count >= max_backups:
        flash(f'Backup limit reached ({max_backups})', 'error')
        conn.close()
        return redirect(url_for('admin_vps_detail', vps_id=vps_id))

    backup_name = request.form.get('name', f'backup-{int(time.time())}')
    vps_data, node = get_node_for_vps(vps_id)

    try:
        if node['is_local']:
            container = client.containers.get(vps['container_id'])
            image_tag = f"backup-{vps['container_name']}-{int(time.time())}"
            image = container.commit(repository=image_tag)
            size_mb = round(image.attrs.get('Size', 0) / (1024 * 1024), 1) if image.attrs.get('Size') else 0
        else:
            resp, code = call_node_api(node['node_url'], node['api_key'],
                f"/api/container/{vps['container_id']}/backup",
                method='POST', data={'name': backup_name})
            if code != 200 or resp.get('error'):
                raise Exception(resp.get('error', 'Failed on remote node'))
            image_tag = resp.get('image_tag', '')
            size_mb = resp.get('size_mb', 0)

        conn.execute('INSERT INTO backups (vps_id, user_id, name, docker_image, size_mb) VALUES (?, ?, ?, ?, ?)',
                    (vps_id, session['user_id'], backup_name, image_tag, size_mb))
        conn.commit()
        flash(f'Backup created: {backup_name}', 'success')
    except Exception as e:
        flash(f'Error creating backup: {str(e)}', 'error')
    finally:
        conn.close()

    return redirect(url_for('admin_vps_detail', vps_id=vps_id))

@app.route('/admin/vps/<int:vps_id>/backup/<int:backup_id>/restore', methods=['POST'])
@admin_required
def admin_restore_backup(vps_id, backup_id):
    conn = get_db()
    vps = conn.execute('SELECT * FROM vps WHERE id = ?', (vps_id,)).fetchone()
    if not vps:
        flash('VPS not found', 'error')
        conn.close()
        return redirect(url_for('admin_all_vps'))

    backup = conn.execute('SELECT * FROM backups WHERE id = ? AND vps_id = ?', (backup_id, vps_id)).fetchone()
    if not backup:
        flash('Backup not found', 'error')
        conn.close()
        return redirect(url_for('admin_vps_detail', vps_id=vps_id))

    backup_image = backup['docker_image']
    backup_name = backup['name']
    container_id = vps['container_id']
    container_name = vps['container_name']
    vps_data, node = get_node_for_vps(vps_id)
    conn.close()

    try:
        if node['is_local']:
            old_container = client.containers.get(container_id)
            old_status = old_container.status
            if old_status == 'running':
                old_container.stop(timeout=5)
            old_container.remove()

            new_container = client.containers.run(
                backup_image,
                detach=True,
                name=container_name,
                hostname=container_name,
                command='sleep infinity'
            )
            conn = get_db()
            conn.execute('UPDATE vps SET container_id = ?, status = ? WHERE id = ?',
                        (new_container.id, 'running' if old_status == 'running' else 'stopped', vps_id))
            conn.commit()
            conn.close()
        else:
            resp, code = call_node_api(node['node_url'], node['api_key'],
                f"/api/container/{container_id}/restore",
                method='POST', data={'image': backup_image})
            if code != 200 or resp.get('error'):
                raise Exception(resp.get('error', 'Failed on remote node'))

        flash(f'VPS restored from: {backup_name}', 'success')
    except Exception as e:
        flash(f'Error restoring backup: {str(e)}', 'error')

    return redirect(url_for('admin_vps_detail', vps_id=vps_id))

@app.route('/admin/vps/<int:vps_id>/backup/<int:backup_id>/delete', methods=['POST'])
@admin_required
def admin_delete_backup(vps_id, backup_id):
    conn = get_db()
    backup = conn.execute('SELECT * FROM backups WHERE id = ? AND vps_id = ?', (backup_id, vps_id)).fetchone()
    if not backup:
        flash('Backup not found', 'error')
        conn.close()
        return redirect(url_for('admin_all_vps'))

    vps_data, node = get_node_for_vps(vps_id)
    try:
        if node['is_local']:
            try:
                client.images.remove(backup['docker_image'], force=True)
            except:
                pass
        else:
            try:
                call_node_api(node['node_url'], node['api_key'],
                    f"/api/image/{backup['docker_image']}/delete", method='POST')
            except:
                pass

        conn.execute('DELETE FROM backups WHERE id = ?', (backup_id,))
        conn.commit()
        flash(f'Backup deleted: {backup["name"]}', 'success')
    except Exception as e:
        flash(f'Error deleting backup: {str(e)}', 'error')
    finally:
        conn.close()

    return redirect(url_for('admin_vps_detail', vps_id=vps_id))

@app.route('/admin/vps/<int:vps_id>/backup/<int:backup_id>/download')
@admin_required
def admin_download_backup(vps_id, backup_id):
    conn = get_db()
    vps = conn.execute('SELECT * FROM vps WHERE id = ?', (vps_id,)).fetchone()
    if not vps:
        flash('VPS not found', 'error')
        conn.close()
        return redirect(url_for('admin_all_vps'))

    backup = conn.execute('SELECT * FROM backups WHERE id = ? AND vps_id = ?', (backup_id, vps_id)).fetchone()
    conn.close()
    if not backup:
        flash('Backup not found', 'error')
        return redirect(url_for('admin_vps_detail', vps_id=vps_id))

    image_tag = backup['docker_image']
    backup_name = backup['name']
    vps_data, node = get_node_for_vps(vps_id)

    try:
        if node['is_local']:
            image = client.images.get(image_tag)
            temp = tempfile.NamedTemporaryFile(delete=False, suffix='.tar')
            temp.close()
            with open(temp.name, 'wb') as f:
                for chunk in image.save():
                    f.write(chunk)
            size = os.path.getsize(temp.name)
            def generate():
                with open(temp.name, 'rb') as f:
                    while True:
                        chunk = f.read(65536)
                        if not chunk:
                            break
                        yield chunk
                os.unlink(temp.name)
            return Response(generate(), mimetype='application/x-tar',
                           headers={'Content-Disposition': f'attachment; filename={backup_name}.tar',
                                    'Content-Length': str(size)})
        else:
            resp, code = call_node_api(node['node_url'], node['api_key'],
                f"/api/image/{image_tag}/export", stream=True)
            if code != 200:
                raise Exception('Failed to export on remote node')
            def generate_remote():
                for chunk in resp.iter_content(chunk_size=65536):
                    yield chunk
            return Response(generate_remote(), mimetype='application/x-tar',
                           headers={'Content-Disposition': f'attachment; filename={backup_name}.tar'})
    except Exception as e:
        flash(f'Error downloading backup: {str(e)}', 'error')
        return redirect(url_for('admin_vps_detail', vps_id=vps_id))

@app.route('/admin/vps/<int:vps_id>/backup/upload', methods=['POST'])
@admin_required
def admin_upload_restore_backup(vps_id):
    conn = get_db()
    vps = conn.execute('SELECT * FROM vps WHERE id = ?', (vps_id,)).fetchone()
    if not vps:
        flash('VPS not found', 'error')
        conn.close()
        return redirect(url_for('admin_all_vps'))
    conn.close()

    if 'backup_file' not in request.files:
        flash('No file selected', 'error')
        return redirect(url_for('admin_vps_detail', vps_id=vps_id))

    f = request.files['backup_file']
    if not f.filename.endswith('.tar'):
        flash('Invalid file type. Only .tar backup files are supported.', 'error')
        return redirect(url_for('admin_vps_detail', vps_id=vps_id))

    backup_name = request.form.get('name', f'upload-{int(time.time())}')
    container_id = vps['container_id']
    container_name = vps['container_name']
    vps_data, node = get_node_for_vps(vps_id)

    try:
        if node['is_local']:
            data = f.read()
            images = client.images.load(data)
            if not images:
                raise Exception('Failed to import image from file')
            imported = images[0]
            image_tag = f"upload-{container_name}-{int(time.time())}"
            imported.tag(image_tag)

            old_container = client.containers.get(container_id)
            old_status = old_container.status
            if old_status == 'running':
                old_container.stop(timeout=5)
            old_container.remove()

            new_container = client.containers.run(
                image_tag, detach=True, name=container_name,
                hostname=container_name, command='sleep infinity'
            )
            conn = get_db()
            size_mb = round(len(data) / (1024 * 1024), 1)
            conn.execute('INSERT INTO backups (vps_id, user_id, name, docker_image, size_mb) VALUES (?, ?, ?, ?, ?)',
                        (vps_id, session['user_id'], backup_name, image_tag, size_mb))
            conn.execute('UPDATE vps SET container_id = ?, status = ? WHERE id = ?',
                        (new_container.id, 'running' if old_status == 'running' else 'stopped', vps_id))
            conn.commit()
            conn.close()
        else:
            image_tag = f"upload-{container_name}-{int(time.time())}"
            resp, code = call_node_api(node['node_url'], node['api_key'],
                "/api/image/import", method='POST',
                files={'file': (f.filename, f.stream, 'application/x-tar')},
                data={'tag': image_tag})
            if code != 200 or resp.get('error'):
                raise Exception(resp.get('error', 'Failed to import on remote node'))

            resp2, code2 = call_node_api(node['node_url'], node['api_key'],
                f"/api/container/{container_id}/restore",
                method='POST', data={'image': image_tag})
            if code2 != 200 or resp2.get('error'):
                raise Exception(resp2.get('error', 'Failed to restore on remote node'))

            conn = get_db()
            size_mb = round(f.content_length / (1024 * 1024), 1) if f.content_length else 0
            conn.execute('INSERT INTO backups (vps_id, user_id, name, docker_image, size_mb) VALUES (?, ?, ?, ?, ?)',
                        (vps_id, session['user_id'], backup_name, image_tag, size_mb))
            conn.commit()
            conn.close()

        log_activity(session['user_id'], 'upload_restore_backup', 'vps',
                    json.dumps({"vps": container_name, "backup": backup_name}), request.remote_addr)
        flash(f'Backup uploaded and VPS restored: {backup_name}', 'success')
    except Exception as e:
        flash(f'Error uploading backup: {str(e)}', 'error')

    return redirect(url_for('admin_vps_detail', vps_id=vps_id))

# ─── Expiration routes ───
@app.route('/admin/vps/<int:vps_id>/set-expiry', methods=['POST'])
@admin_required
def set_vps_expiry(vps_id):
    conn = get_db()
    vps = conn.execute('SELECT * FROM vps WHERE id = ?', (vps_id,)).fetchone()
    if not vps:
        flash('VPS not found', 'error')
        conn.close()
        return redirect(url_for('admin_all_vps'))

    expires_at = request.form.get('expires_at', '')
    if expires_at:
        conn.execute('UPDATE vps SET expires_at = ? WHERE id = ?', (expires_at, vps_id))
        flash(f'Expiration set to {expires_at}', 'success')
    else:
        conn.execute('UPDATE vps SET expires_at = NULL WHERE id = ?', (vps_id,))
        flash('Expiration cleared', 'success')

    conn.commit()
    conn.close()
    return redirect(url_for('admin_vps_detail', vps_id=vps_id))

@app.route('/admin/vps/<int:vps_id>/clear-expiry', methods=['POST'])
@admin_required
def clear_vps_expiry(vps_id):
    conn = get_db()
    conn.execute('UPDATE vps SET expires_at = NULL WHERE id = ?', (vps_id,))
    conn.commit()
    conn.close()
    flash('Expiration cleared', 'success')
    return redirect(url_for('admin_vps_detail', vps_id=vps_id))

# ─── Usage report ───
@app.route('/admin/usage')
@admin_required
def admin_usage():
    conn = get_db()
    usage = conn.execute('''
        SELECT u.id, u.username, u.created_at as user_created,
            COUNT(v.id) as vps_count,
            SUM(CASE WHEN v.status = 'running' THEN 1 ELSE 0 END) as running_count,
            SUM(CASE WHEN v.status != 'running' THEN 1 ELSE 0 END) as stopped_count,
            COALESCE(SUM(CAST(REPLACE(REPLACE(v.ram, 'GB', ''), 'MB', '') AS REAL)), 0) as total_ram,
            COALESCE(SUM(CAST(REPLACE(v.cpu, ' vCPU', '') AS INTEGER)), 0) as total_cpu,
            COALESCE(SUM(CAST(REPLACE(v.disk, 'GB', '') AS REAL)), 0) as total_disk
        FROM users u
        LEFT JOIN vps v ON u.id = v.user_id
        GROUP BY u.id
        ORDER BY total_ram DESC
    ''').fetchall()

    user_live_stats = {}
    for u in usage:
        uid = u['id']
        user_vps = conn.execute('SELECT id, container_id, node_id, status FROM vps WHERE user_id = ?', (uid,)).fetchall()
        live_cpu = 0.0
        live_ram_mb = 0
        live_disk_gb = 0.0
        for v in user_vps:
            if v['status'] != 'running' or not v['container_id']:
                continue
            try:
                vps_data, node = get_node_for_vps(v['id'])
                if node['is_local']:
                    container = client.containers.get(v['container_id'])
                    stats = container.stats(stream=False)
                    cpu_delta = stats['cpu_stats']['cpu_usage']['total_usage'] - stats['precpu_stats']['cpu_usage']['total_usage']
                    system_delta = stats['cpu_stats']['system_cpu_usage'] - stats['precpu_stats']['system_cpu_usage']
                    num_cpus = stats['cpu_stats']['online_cpus']
                    live_cpu += (cpu_delta / system_delta * num_cpus * 100.0) if system_delta > 0 else 0
                    live_ram_mb += stats['memory_stats'].get('usage', 0) // (1024 * 1024)
                else:
                    resp, code = call_node_api(node['node_url'], node['api_key'],
                        f"/api/container/{v['container_id']}/stats")
                    if code == 200 and not resp.get('error'):
                        live_cpu += resp.get('cpu_percent', 0)
                        live_ram_mb += resp.get('memory_used', 0)
            except:
                pass
        user_live_stats[uid] = {'live_cpu': round(live_cpu, 1), 'live_ram_mb': live_ram_mb}

    totals = conn.execute('''
        SELECT
            COUNT(*) as total_vps,
            SUM(CASE WHEN status = 'running' THEN 1 ELSE 0 END) as running,
            COALESCE(SUM(CAST(REPLACE(REPLACE(ram, 'GB', ''), 'MB', '') AS REAL)), 0) as total_ram,
            COALESCE(SUM(CAST(REPLACE(cpu, ' vCPU', '') AS INTEGER)), 0) as total_cpu,
            COALESCE(SUM(CAST(REPLACE(disk, 'GB', '') AS REAL)), 0) as total_disk
        FROM vps
    ''').fetchone()
    conn.close()

    return render_template('usage.html', usage=usage, totals=totals, live_stats=user_live_stats)

# ─── Expiring VPS page ───
@app.route('/admin/expiring')
@admin_required
def admin_expiring():
    conn = get_db()
    expiring = conn.execute('''
        SELECT v.*, u.username,
            CAST(julianday(v.expires_at) - julianday('now') AS INTEGER) as days_left
        FROM vps v
        JOIN users u ON v.user_id = u.id
        WHERE v.expires_at IS NOT NULL
        ORDER BY v.expires_at ASC
    ''').fetchall()
    conn.close()
    return render_template('expiring_vps.html', vps_list=expiring)

if __name__ == '__main__':
    init_db()
    migrate_nodes()

    conn = get_db()
    admin = conn.execute('SELECT * FROM users WHERE is_admin = 1').fetchone()
    if not admin:
        api_key = generate_api_key()
        conn.execute('INSERT INTO users (username, email, password, is_admin, api_key) VALUES (?, ?, ?, ?, ?)',
                    ('admin', 'admin@vps.com', hash_password('admin123'), 1, api_key))
        conn.commit()
        print("Default admin created: admin / admin123")
    conn.close()

    import threading
    t = threading.Thread(target=check_expirations, daemon=True)
    t.start()

    import time as _time
    def schedule_loop():
        last_minute = None
        while True:
            now = datetime.now()
            current_minute = now.strftime('%H:%M')
            if current_minute != last_minute:
                check_schedules()
                last_minute = current_minute
            _time.sleep(30)
    st = threading.Thread(target=schedule_loop, daemon=True)
    st.start()

    app.run(host='0.0.0.0', port=5000, debug=True)
