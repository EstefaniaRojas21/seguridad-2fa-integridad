"""
Aplicación Web para el Sistema de Autenticación y Comunicación Segura
Interfaz web para demostrar las funcionalidades del sistema.
"""

import os
import sys
from flask import Flask, render_template, request, redirect, url_for, session, flash
from datetime import datetime

# Agregar el directorio actual y padre al path para importar módulos
current_dir = os.path.dirname(__file__)
parent_dir = os.path.dirname(current_dir)
sys.path.insert(0, current_dir)
sys.path.insert(0, parent_dir)

from auth.authenticator import AuthenticationManager
from communication.communication_manager import CommunicationManager
from config import SECRET_KEY, PRIMARY_SYSTEM_ID, SECONDARY_SYSTEM_ID

app = Flask(__name__)
app.secret_key = SECRET_KEY

# Inicializar gestores
auth_manager = AuthenticationManager()
comm_manager = CommunicationManager(SECRET_KEY)

@app.route('/debug')
def debug():
    """Página de debug para ver usuarios disponibles."""
    users = auth_manager.user_repo.get_all_users()
    return render_template('debug.html', users=users)

@app.route('/test_login/<username>/<password>')
def test_login(username, password):
    """Ruta de prueba para validar credenciales."""
    user = auth_manager.user_repo.find_by_username(username)
    if not user:
        return {
            'success': False,
            'message': f'Usuario "{username}" no encontrado',
            'user_exists': False
        }
    
    valid, msg = auth_manager.password_manager.verify_password(password, user.password_hash)
    return {
        'success': valid,
        'message': msg,
        'user_exists': True,
        'username': username,
        'user_id': user.user_id,
        '2fa_enabled': user.two_fa_enabled
    }

@app.route('/')
def index():
    """Página principal."""
    if 'session_id' in session and auth_manager.is_user_authenticated(session['session_id']):
        return redirect(url_for('dashboard'))
    return render_template('index.html')

@app.route('/register', methods=['GET', 'POST'])
def register():
    """Registro de usuario."""
    if request.method == 'POST':
        try:
            username = request.form.get('username', '').strip()
            email = request.form.get('email', '').strip()
            password = request.form.get('password', '').strip()
            enable_2fa = 'enable_2fa' in request.form

            # Validar que los campos no estén vacíos
            if not username or not email or not password:
                flash('Por favor, completa todos los campos', 'error')
                return render_template('register.html')

            success, message = auth_manager.register_user(username, email, password, enable_2fa)

            if success:
                flash(message, 'success')
                return redirect(url_for('login'))
            else:
                flash(message, 'error')
        except Exception as e:
            flash(f'Error durante el registro: {str(e)}', 'error')

    return render_template('register.html')

@app.route('/login', methods=['GET', 'POST'])
def login():
    """Login con 2FA."""
    if request.method == 'POST':
        try:
            username = request.form.get('username', '').strip()
            password = request.form.get('password', '').strip()

            if not username or not password:
                flash('Por favor, ingresa usuario y contraseña', 'error')
                return render_template('login.html')

            # Paso 1: Validar credenciales
            valid, message, user_id = auth_manager.validate_credentials(username, password)

            if not valid:
                flash(message, 'error')
                return render_template('login.html')

            # Si 2FA no es requerido, crear sesión directamente
            if "2FA" not in message:
                session_id = auth_manager.create_session(user_id)
                session['session_id'] = session_id
                session['user_id'] = user_id
                flash("Autenticación exitosa", 'success')
                return redirect(url_for('dashboard'))

            # 2FA requerido
            session['temp_user_id'] = user_id
            session['temp_username'] = username
            session.modified = True  # Forzar guardado de la sesión
            success, challenge_msg, qr_uri = auth_manager.initiate_2fa_challenge(user_id)

            if success:
                flash(challenge_msg, 'info')
                print(f"[DEBUG] 2FA Challenge iniciado - User ID: {user_id}, Session: {session.get('temp_user_id')}")
                return render_template('login_2fa.html', qr_uri=qr_uri, username=username)
            else:
                flash(challenge_msg, 'error')
                return render_template('login.html')
        except Exception as e:
            flash(f'Error durante el login: {str(e)}', 'error')

    return render_template('login.html')

@app.route('/login_2fa', methods=['GET', 'POST'])
def login_2fa():
    """Verificación de 2FA."""
    print(f"[DEBUG] login_2fa - Session keys: {list(session.keys())}")
    print(f"[DEBUG] login_2fa - temp_user_id in session: {'temp_user_id' in session}")
    
    if 'temp_user_id' not in session:
        print(f"[DEBUG] Session lost! Redirecting to login")
        flash('Tu sesión ha expirado. Por favor, inicia sesión nuevamente.', 'error')
        return redirect(url_for('login'))

    if request.method == 'POST':
        try:
            code = request.form.get('code', '').strip()
            if not code:
                flash('Por favor, ingresa el código 2FA de 6 dígitos', 'error')
                user_id = session.get('temp_user_id')
                username = session.get('temp_username', 'Usuario')
                return render_template('login_2fa.html', username=username)
            
            if len(code) != 6 or not code.isdigit():
                flash('El código debe tener exactamente 6 dígitos', 'error')
                username = session.get('temp_username', 'Usuario')
                return render_template('login_2fa.html', username=username)
            
            user_id = session['temp_user_id']
            user = auth_manager.user_repo.find_by_user_id(user_id)
            print(f"[DEBUG] ===== VERIFICACIÓN 2FA =====")
            print(f"[DEBUG] Username: {user.username}")
            print(f"[DEBUG] User ID: {user_id}")
            print(f"[DEBUG] Código ingresado: '{code}'")
            print(f"[DEBUG] Longitud código: {len(code)}")
            print(f"[DEBUG] Es dígito: {code.isdigit()}")
            print(f"[DEBUG] Secreto 2FA: {user.two_fa_secret}")
            print(f"[DEBUG] Timestamp actual: {datetime.now()}")

            valid, message = auth_manager.verify_2fa_code(user_id, code)
            print(f"[DEBUG] Resultado verify_2fa_code: valid={valid}, message={message}")
            print(f"[DEBUG] ===== FIN VERIFICACIÓN =====")

            if valid:
                session_id = auth_manager.create_session(user_id, True)
                session['session_id'] = session_id
                session['user_id'] = user_id
                session.modified = True
                session.pop('temp_user_id', None)
                session.pop('temp_username', None)
                flash(message, 'success')
                print(f"[DEBUG] LOGIN 2FA EXITOSO!")
                return redirect(url_for('dashboard'))
            else:
                flash(f'Código inválido: {message}. Intenta nuevamente.', 'error')
                username = session.get('temp_username', 'Usuario')
                return render_template('login_2fa.html', username=username)
        except Exception as e:
            print(f"[DEBUG] Error en 2FA: {e}")
            flash(f'Error verificando 2FA: {str(e)}', 'error')
            username = session.get('temp_username', 'Usuario')
            return render_template('login_2fa.html', username=username)

    username = session.get('temp_username', 'Usuario')
    return render_template('login_2fa.html', username=username)

@app.route('/dashboard')
def dashboard():
    """Panel de control del usuario autenticado."""
    if 'session_id' not in session or not auth_manager.is_user_authenticated(session['session_id']):
        return redirect(url_for('login'))

    user = auth_manager.get_authenticated_user(session['session_id'])
    messages = comm_manager.get_messages_for_system(PRIMARY_SYSTEM_ID, sender=True)

    return render_template('dashboard.html', user=user, messages=messages)

@app.route('/send_message', methods=['GET', 'POST'])
def send_message():
    """Enviar mensaje."""
    if 'session_id' not in session or not auth_manager.is_user_authenticated(session['session_id']):
        return redirect(url_for('login'))

    if request.method == 'POST':
        try:
            content = request.form.get('content', '').strip()
            if not content:
                flash('Por favor, escribe un mensaje', 'error')
                return render_template('send_message.html')

            user = auth_manager.get_authenticated_user(session['session_id'])

            success, message, msg_id = comm_manager.send_message(
                PRIMARY_SYSTEM_ID, SECONDARY_SYSTEM_ID, content, user.user_id
            )

            if success:
                flash(f"Mensaje enviado exitosamente. ID: {msg_id}", 'success')
            else:
                flash(message, 'error')

            return redirect(url_for('dashboard'))
        except Exception as e:
            flash(f'Error enviando mensaje: {str(e)}', 'error')

    return render_template('send_message.html')

@app.route('/receive_message/<message_id>')
def receive_message(message_id):
    """Recibir y verificar mensaje."""
    if 'session_id' not in session or not auth_manager.is_user_authenticated(session['session_id']):
        return redirect(url_for('login'))

    success, message, msg_obj = comm_manager.receive_message(message_id, PRIMARY_SYSTEM_ID)

    if success:
        flash(message, 'success')
    else:
        flash(message, 'error')

    return redirect(url_for('dashboard'))

@app.route('/logout')
def logout():
    """Cerrar sesión."""
    if 'session_id' in session:
        auth_manager.logout(session['session_id'])
        session.clear()
    return redirect(url_for('index'))

if __name__ == '__main__':
    app.run(debug=True, host='0.0.0.0', port=5000)