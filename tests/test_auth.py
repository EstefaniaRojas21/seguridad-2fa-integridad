"""
Tests de Autenticación de Dos Pasos
Valida el funcionamiento del módulo de 2FA TOTP y OTP.
"""

import unittest
import pyotp
from datetime import datetime, timedelta
from src.auth.two_factor_authenticator import TwoFactorAuthenticator
from src.auth.authenticator import AuthenticationManager
from src.config import TWO_FA_TIMEOUT, TWO_FA_MAX_ATTEMPTS


class TestTwoFactorAuthenticator(unittest.TestCase):
    """Tests para el autenticador de dos factores."""
    
    def setUp(self):
        """Configuración inicial para cada test."""
        self.authenticator = TwoFactorAuthenticator(method='totp')
    
    def test_generate_secret(self):
        """Verifica que se genere un secreto TOTP válido."""
        secret = self.authenticator.generate_secret()
        self.assertIsNotNone(secret)
        self.assertTrue(len(secret) > 0)
        # Debe ser Base32
        self.assertTrue(all(c in 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567=' for c in secret))
    
    def test_totp_provisioning_uri(self):
        """Verifica la generación del URI de provisioning para QR."""
        secret = self.authenticator.generate_secret()
        uri = self.authenticator.get_totp_provisioning_uri(
            secret,
            "testuser",
            "TestApp"
        )
        self.assertIn("otpauth://totp/", uri)
        self.assertIn("testuser", uri)
        self.assertIn("TestApp", uri)
    
    def test_verify_totp_correct_code(self):
        """Verifica que un código TOTP correcto se acepte."""
        secret = self.authenticator.generate_secret()
        totp = pyotp.TOTP(secret)
        code = totp.now()
        
        is_valid = self.authenticator.verify_totp(secret, code)
        self.assertTrue(is_valid)
    
    def test_verify_totp_incorrect_code(self):
        """Verifica que un código TOTP incorrecto se rechace."""
        secret = self.authenticator.generate_secret()
        
        is_valid = self.authenticator.verify_totp(secret, "000000")
        self.assertFalse(is_valid)
    
    def test_otp_code_generation(self):
        """Verifica la generación de códigos OTP."""
        authenticator_otp = TwoFactorAuthenticator(method='email_otp')
        user_id = "test_user"
        
        code = authenticator_otp.generate_otp_code(user_id)
        self.assertEqual(len(code), 6)
        self.assertTrue(code.isdigit())
    
    def test_otp_code_expiration(self):
        """Verifica que los códigos OTP expiren correctamente."""
        authenticator_otp = TwoFactorAuthenticator(method='email_otp')
        user_id = "test_user"
        
        # Generar código
        code = authenticator_otp.generate_otp_code(user_id)
        
        # Simular paso de tiempo (mayor que timeout)
        authenticator_otp.pending_otp[user_id]['generated_at'] = \
            datetime.now() - timedelta(seconds=TWO_FA_TIMEOUT + 100)
        
        # Intento fallido por expiración
        is_valid, msg = authenticator_otp.verify_otp_code(user_id, code)
        self.assertFalse(is_valid)
        self.assertIn("expirado", msg.lower())


class TestAuthenticationManager(unittest.TestCase):
    """Tests para el gestor de autenticación."""
    
    def setUp(self):
        """Configuración inicial para cada test."""
        self.auth_manager = AuthenticationManager()
    
    def test_register_user_success(self):
        """Verifica el registro exitoso de un usuario."""
        success, msg = self.auth_manager.register_user(
            username="testuser",
            email="test@example.com",
            password="SecurePass123!",
            enable_2fa=False
        )
        self.assertTrue(success)
        self.assertIn("registrado", msg.lower())
    
    def test_register_user_weak_password(self):
        """Verifica que se rechace una contraseña débil."""
        success, msg = self.auth_manager.register_user(
            username="weakuser",
            email="weak@example.com",
            password="weak",
            enable_2fa=False
        )
        self.assertFalse(success)
        self.assertIn("contraseña", msg.lower())
    
    def test_register_duplicate_user(self):
        """Verifica que no se registren usuarios duplicados."""
        # Primer registro
        self.auth_manager.register_user(
            username="duplicate",
            email="dup@example.com",
            password="SecurePass123!"
        )
        
        # Intento de duplicado
        success, msg = self.auth_manager.register_user(
            username="duplicate",
            email="dup2@example.com",
            password="SecurePass456!"
        )
        self.assertFalse(success)
        self.assertIn("existe", msg.lower())
    
    def test_validate_credentials_correct(self):
        """Verifica autenticación con credenciales correctas."""
        # Registrar
        self.auth_manager.register_user(
            username="validuser",
            email="valid@example.com",
            password="SecurePass123!",
            enable_2fa=False
        )
        
        # Validar
        is_valid, msg, user_id = self.auth_manager.validate_credentials(
            "validuser",
            "SecurePass123!"
        )
        self.assertTrue(is_valid)
        self.assertIsNotNone(user_id)
    
    def test_validate_credentials_incorrect_password(self):
        """Verifica rechazo con contraseña incorrecta."""
        #istrar
        self.auth_manager.register_user(
            username="invaliduser",
            email="invalid@example.com",
            password="SecurePass123!"
        )
        
        # Validar con contraseña incorrecta
        is_valid, msg, user_id = self.auth_manager.validate_credentials(
            "invaliduser",
            "WrongPassword123!"
        )
        self.assertFalse(is_valid)
        self.assertIsNone(user_id)
    
    def test_create_and_validate_session(self):
        """Verifica creación y validación de sesiones."""
        # Registrar y autenticar
        self.auth_manager.register_user(
            username="sessionuser",
            email="session@example.com",
            password="SecurePass123!",
            enable_2fa=False
        )
        
        is_valid, _, user_id = self.auth_manager.validate_credentials(
            "sessionuser",
            "SecurePass123!"
        )
        
        # Crear sesión
        session_id = self.auth_manager.create_session(user_id)
        self.assertIsNotNone(session_id)
        
        # Validar sesión
        is_valid, returned_user_id = self.auth_manager.is_session_valid(session_id)
        self.assertTrue(is_valid)
        self.assertEqual(user_id, returned_user_id)
    
    def test_session_expiration(self):
        """Verifica que las sesiones expiren correctamente."""
        # Crear sesión con expiración próxima
        session_id = self.auth_manager.create_session("user123")
        self.auth_manager.sessions[session_id]['expires_at'] = \
            datetime.now() - timedelta(seconds=1)
        
        # Intentar validar sesión expirada
        is_valid, _ = self.auth_manager.is_session_valid(session_id)
        self.assertFalse(is_valid)
    
    def test_logout(self):
        """Verifica el cierre de sesión."""
        # Crear sesión
        session_id = self.auth_manager.create_session("user123")
        
        # Verificar que existe
        is_valid, _ = self.auth_manager.is_session_valid(session_id)
        self.assertTrue(is_valid)
        
        # Cerrar sesión
        self.auth_manager.logout(session_id)
        
        # Verificar que no existe
        is_valid, _ = self.auth_manager.is_session_valid(session_id)
        self.assertFalse(is_valid)


if __name__ == '__main__':
    unittest.main()
