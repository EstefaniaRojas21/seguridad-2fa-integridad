"""
Gestor de Autenticación de Dos Pasos (2FA) - TOTP (Time-based One-Time Password)
Implementa RFC 6238 para generación de códigos de tiempo basado.
"""

import pyotp
import secrets
import time
from datetime import datetime, timedelta
from typing import Tuple, Optional
from src.config import (
    TWO_FA_TIMEOUT,
    TWO_FA_MAX_ATTEMPTS,
    TWO_FA_CODE_LENGTH,
    TWO_FA_METHOD,
)


class TwoFactorAuthenticator:
    """
    Gestor de autenticación de dos factores.
    Soporta múltiples métodos: TOTP, Email OTP, SMS OTP.
    """
    
    def __init__(self, method: str = TWO_FA_METHOD):
        """
        Inicializa el autenticador.
        
        Args:
            method: Método de 2FA ('totp', 'email_otp', 'sms_otp')
        """
        self.method = method
        self.otp_attempts = {}  # {user_id: {'attempts': int, 'locked_until': datetime}}
        self.pending_otp = {}   # {user_id: {'code': str, 'generated_at': datetime}}
    
    def generate_secret(self) -> str:
        """
        Genera un secreto compartido para TOTP.
        Se debe almacenar de forma segura en la cuenta del usuario.
        
        Returns:
            Secreto Base32 codificado
        """
        if self.method == 'totp':
            return pyotp.random_base32()
        else:
            raise ValueError(f"Método no disponible: {self.method}")
    
    def get_totp_provisioning_uri(self, secret: str, username: str, issuer: str = "SistemaSeguridad") -> str:
        """
        Genera URI para QR code (para escanear con Google Authenticator, Authy, etc).
        
        Args:
            secret: Secreto TOTP del usuario
            username: Nombre de usuario
            issuer: Nombre de la aplicación
            
        Returns:
            URI para QR code
        """
        totp = pyotp.TOTP(secret)
        return totp.provisioning_uri(name=username, issuer_name=issuer)
    
    def generate_otp_code(self, user_id: str) -> str:
        """
        Genera un código OTP único.
        
        Args:
            user_id: ID del usuario
            
        Returns:
            Código OTP de 6 dígitos
        """
        if self.method == 'totp':
            raise ValueError("Use verify_totp() para TOTP, no genere códigos")
        
        # Para email_otp y sms_otp
        code = ''.join([str(secrets.randbelow(10)) for _ in range(TWO_FA_CODE_LENGTH)])
        self.pending_otp[user_id] = {
            'code': code,
            'generated_at': datetime.now(),
            'attempts': 0
        }
        return code
    
    def verify_totp(self, secret: str, code: str, window: int = 1) -> bool:
        """
        Verifica un código TOTP.
        
        Args:
            secret: Secreto TOTP del usuario
            code: Código a verificar
            window: Ventana de tolerancia en periodos de 30 segundos
            
        Returns:
            True si el código es válido
        """
        if self.method != 'totp':
            return False
        
        try:
            totp = pyotp.TOTP(secret)
            return totp.verify(code, valid_window=window)
        except Exception:
            return False
    
    def verify_otp_code(self, user_id: str, code: str) -> Tuple[bool, str]:
        """
        Verifica un código OTP generado.
        
        Args:
            user_id: ID del usuario
            code: Código a verificar
            
        Returns:
            Tupla (es_válido, mensaje)
        """
        if self.method == 'totp':
            return False, "Use verify_totp() para TOTP"
        
        # Verificar si el usuario está bloqueado
        if user_id in self.otp_attempts:
            attempt_info = self.otp_attempts[user_id]
            if attempt_info['locked_until'] and datetime.now() < attempt_info['locked_until']:
                remaining = (attempt_info['locked_until'] - datetime.now()).total_seconds()
                return False, f"Cuenta bloqueada. Intente en {int(remaining)} segundos"
        
        # Verificar si existe OTP pendiente
        if user_id not in self.pending_otp:
            return False, "No hay código OTP generado"
        
        otp_data = self.pending_otp[user_id]
        
        # Verificar timeout
        elapsed = (datetime.now() - otp_data['generated_at']).total_seconds()
        if elapsed > TWO_FA_TIMEOUT:
            del self.pending_otp[user_id]
            return False, "Código OTP expirado"
        
        # Verificar intentos máximos
        if otp_data['attempts'] >= TWO_FA_MAX_ATTEMPTS:
            self.otp_attempts[user_id] = {
                'attempts': 0,
                'locked_until': datetime.now() + timedelta(seconds=300)
            }
            del self.pending_otp[user_id]
            return False, f"Máximo de intentos alcanzado. Bloqueado por {TWO_FA_TIMEOUT} segundos"
        
        # Comparar código
        if secrets.compare_digest(code, otp_data['code']):
            # Éxito
            del self.pending_otp[user_id]
            if user_id in self.otp_attempts:
                del self.otp_attempts[user_id]
            return True, "Código OTP válido"
        else:
            # Intento fallido
            otp_data['attempts'] += 1
            remaining_attempts = TWO_FA_MAX_ATTEMPTS - otp_data['attempts']
            return False, f"Código OTP inválido. {remaining_attempts} intentos restantes"
    
    def is_2fa_verified(self, user_id: str) -> bool:
        """Verifica si el usuario ha completado exitosamente 2FA."""
        # En este caso, verificamos que no haya OTP pendiente (fue verificado)
        return user_id not in self.pending_otp
    
    def clear_2fa_session(self, user_id: str) -> None:
        """Limpia la sesión de 2FA del usuario."""
        if user_id in self.pending_otp:
            del self.pending_otp[user_id]
