"""
Módulo de Autenticación Principal
Orquesta el proceso de autenticación con soporte para 2FA.
Separación clara entre validación de credenciales y segundo factor.
"""

import logging
from datetime import datetime, timedelta
from typing import Tuple, Optional, Dict
from src.config import TWO_FA_ENABLE
from .user_repository import UserRepository
from .password_manager import PasswordManager
from .two_factor_authenticator import TwoFactorAuthenticator
from .user_entity import User


class AuthenticationManager:
    """
    Gestor centralizado de autenticación.
    Implementa el flujo de autenticación de dos pasos.
    
    Arquitectura:
    1. Validación de credenciales (usuario/contraseña)
    2. Generación de desafío 2FA
    3. Verificación de 2FA
    4. Generación de sesión de autenticado
    """
    
    def __init__(self):
        """Inicializa el gestor de autenticación."""
        self.user_repo = UserRepository()
        self.password_manager = PasswordManager()
        self.two_fa = TwoFactorAuthenticator()
        
        # Sesiones activas: {session_id: {'user_id': str, 'created_at': datetime, 'expires_at': datetime, '2fa_verified': bool}}
        self.sessions = {}
        
        # Configurar logging
        self.logger = logging.getLogger(__name__)
    
    # ========================================================================
    # FASE 1: VALIDACIÓN DE CREDENCIALES
    # ========================================================================
    
    def register_user(self, username: str, email: str, password: str, 
                     enable_2fa: bool = False) -> Tuple[bool, str]:
        """
        Registra un nuevo usuario en el sistema.
        
        Args:
            username: Nombre de usuario único
            email: Correo electrónico del usuario
            password: Contraseña en texto plano
            enable_2fa: Habilitar 2FA para este usuario
            
        Returns:
            Tupla (éxito, mensaje)
        """
        # Validar que el usuario no exista
        if self.user_repo.user_exists(username):
            return False, "El usuario ya existe"
        
        # Validar fortaleza de contraseña
        is_valid, error_msg = self.password_manager.validate_password_strength(password)
        if not is_valid:
            return False, f"Contraseña débil: {error_msg}"
        
        try:
            # Hash seguro de contraseña
            password_hash = self.password_manager.hash_password(password)
            
            # Crear usuario
            user = User(
                username=username,
                email=email,
                password_hash=password_hash,
                two_fa_enabled=enable_2fa
            )
            
            # Si 2FA está habilitado, generar secreto
            if enable_2fa:
                user.two_fa_secret = self.two_fa.generate_secret()
            
            # Guardar usuario
            if self.user_repo.save(user):
                self.logger.info(f"Usuario registrado: {username}")
                return True, f"Usuario '{username}' registrado exitosamente"
            else:
                return False, "Error al guardar usuario en el sistema"
        
        except Exception as e:
            self.logger.error(f"Error en registro: {e}")
            return False, f"Error durante el registro: {str(e)}"
    
    def validate_credentials(self, username: str, password: str) -> Tuple[bool, str, Optional[str]]:
        """
        PASO 1: Valida las credenciales (usuario y contraseña).
        Si son válidas pero 2FA está habilitado, genera desafío 2FA.
        
        Args:
            username: Nombre de usuario
            password: Contraseña en texto plano
            
        Returns:
            Tupla (es_válido, mensaje, user_id)
        """
        # Buscar usuario
        user = self.user_repo.find_by_username(username)
        if not user:
            self.logger.warning(f"Intento de login con usuario inexistente: {username}")
            return False, "Usuario o contraseña incorrectos", None
        
        # Verificar si la cuenta está activa
        if not user.is_active:
            return False, "Cuenta desactivada. Contacte al administrador", None
        
        # Verificar si la cuenta está bloqueada
        if user.locked_until and datetime.now() < user.locked_until:
            remaining = (user.locked_until - datetime.now()).total_seconds()
            return False, f"Cuenta bloqueada por seguridad. Intente en {int(remaining)} segundos", None
        
        # Verificar contraseña
        if not self.password_manager.verify_password(password, user.password_hash):
            # Incrementar intentos fallidos
            user.failed_login_attempts += 1
            
            # Bloquear la cuenta después de 5 intentos fallidos
            if user.failed_login_attempts >= 5:
                user.locked_until = datetime.now() + timedelta(minutes=15)
                self.logger.warning(f"Cuenta bloqueada por seguridad: {username}")
            
            self.user_repo.save(user)
            self.logger.warning(f"Intento de login fallido: {username}")
            return False, "Usuario o contraseña incorrectos", None
        
        # Contraseña correcta - reiniciar intentos fallidos
        user.failed_login_attempts = 0
        user.last_login = datetime.now()
        self.user_repo.save(user)
        
        if TWO_FA_ENABLE and user.two_fa_enabled:
            # 2FA habilitado - generar desafío
            return True, "Credenciales correctas. Completar verificación 2FA", user.user_id
        else:
            # 2FA deshabilitado - autenticación completada
            return True, "Autenticación exitosa", user.user_id
    
    # ========================================================================
    # FASE 2: GENERACIÓN Y VERIFICACIÓN DE 2FA
    # ========================================================================
    
    def initiate_2fa_challenge(self, user_id: str, method: Optional[str] = None) -> Tuple[bool, str, Optional[str]]:
        """
        PASO 2: Inicia desafío 2FA para un usuario.
        
        Args:
            user_id: ID del usuario autenticado con credenciales
            method: Método específico (totp, email_otp, sms_otp)
            
        Returns:
            Tupla (éxito, mensaje, uri_qr_si_totp)
        """
        user = self.user_repo.find_by_user_id(user_id)
        if not user or not user.two_fa_enabled:
            return False, "2FA no está habilitado para este usuario", None
        
        if self.two_fa.method == 'totp':
            # TOTP: retornar URI para QR code (el usuario debe scanear)
            uri = self.two_fa.get_totp_provisioning_uri(
                user.two_fa_secret,
                user.username,
                issuer="SistemaSeguridad"
            )
            return True, "Escanee el código QR con su autenticador", uri
        else:
            # Email OTP o SMS OTP: generar y enviar código
            code = self.two_fa.generate_otp_code(user_id)
            # TODO: Aquí iría el envío real (email/SMS)
            self.logger.info(f"Código OTP generado para {user.username}: {code}")
            return True, f"Código enviado al correo {user.email}", None
    
    def verify_2fa_code(self, user_id: str, code: str) -> Tuple[bool, str]:
        """
        PASO 3: Verifica el código 2FA proporcionado por el usuario.
        
        Args:
            user_id: ID del usuario
            code: Código 2FA proporcionado
            
        Returns:
            Tupla (es_válido, mensaje)
        """
        user = self.user_repo.find_by_user_id(user_id)
        if not user:
            return False, "Usuario no encontrado"
        
        if self.two_fa.method == 'totp':
            # Verificar TOTP con window=2 para mayor tolerancia a desincronización
            if self.two_fa.verify_totp(user.two_fa_secret, code, window=2):
                return True, "Código TOTP válido - Autenticación completada"
            else:
                return False, "Código TOTP inválido"
        else:
            # Verificar OTP
            return self.two_fa.verify_otp_code(user_id, code)
    
    # ========================================================================
    # FASE 3: GESTIÓN DE SESIONES
    # ========================================================================
    
    def create_session(self, user_id: str, two_fa_verified: bool = True) -> str:
        """
        Crea una sesión de autenticación tras verificación exitosa.
        
        Args:
            user_id: ID del usuario autenticado
            two_fa_verified: Si 2FA fue completado
            
        Returns:
            Session ID
        """
        import secrets
        
        session_id = secrets.token_urlsafe(32)
        self.sessions[session_id] = {
            'user_id': user_id,
            'created_at': datetime.now(),
            'expires_at': datetime.now() + timedelta(hours=8),
            '2fa_verified': two_fa_verified
        }
        
        self.logger.info(f"Sesión creada para usuario: {user_id}")
        return session_id
    
    def is_session_valid(self, session_id: str) -> Tuple[bool, Optional[str]]:
        """
        Verifica si una sesión es válida.
        
        Args:
            session_id: ID de la sesión
            
        Returns:
            Tupla (es_válida, user_id o None)
        """
        if session_id not in self.sessions:
            return False, None
        
        session = self.sessions[session_id]
        
        # Verificar expiración
        if datetime.now() > session['expires_at']:
            del self.sessions[session_id]
            return False, None
        
        return True, session['user_id']
    
    def invalidate_session(self, session_id: str) -> bool:
        """Invalida (cierra) una sesión."""
        if session_id in self.sessions:
            del self.sessions[session_id]
            return True
        return False
    
    def get_authenticated_user(self, session_id: str) -> Optional[User]:
        """Obtiene el usuario autenticado de una sesión válida."""
        is_valid, user_id = self.is_session_valid(session_id)
        if is_valid:
            return self.user_repo.find_by_user_id(user_id)
        return None
    
    # ========================================================================
    # UTILIDADES
    # ========================================================================
    
    def logout(self, session_id: str) -> bool:
        """Cierra la sesión del usuario."""
        return self.invalidate_session(session_id)
    
    def is_user_authenticated(self, session_id: str) -> bool:
        """Verifica si hay una sesión autenticada válida."""
        is_valid, _ = self.is_session_valid(session_id)
        return is_valid
