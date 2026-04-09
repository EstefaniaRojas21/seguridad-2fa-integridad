"""
Tests de Contraseñas
Valida la seguridad y manejo de contraseñas.
"""

import unittest
from src.auth.password_manager import PasswordManager


class TestPasswordManager(unittest.TestCase):
    """Tests para el gestor de contraseñas."""
    
    def test_validate_strong_password(self):
        """Verifica que una contraseña fuerte se acepte."""
        password = "SecurePass123!"
        is_valid, msg = PasswordManager.validate_password_strength(password)
        self.assertTrue(is_valid)
    
    def test_validate_weak_password_too_short(self):
        """Verifica que contraseñas muy cortas se rechacen."""
        password = "Short1!"
        is_valid, msg = PasswordManager.validate_password_strength(password)
        self.assertFalse(is_valid)
        self.assertIn("caracteres", msg.lower())
    
    def test_validate_no_uppercase(self):
        """Verifica que contraseñas sin mayúsculas se rechacen."""
        password = "nouppercases123!"
        is_valid, msg = PasswordManager.validate_password_strength(password)
        self.assertFalse(is_valid)
        self.assertIn("mayúscula", msg.lower())
    
    def test_validate_no_numbers(self):
        """Verifica que contraseñas sin números se rechacen."""
        password = "NoNumbers!"
        is_valid, msg = PasswordManager.validate_password_strength(password)
        self.assertFalse(is_valid)
        self.assertIn("número", msg.lower())
    
    def test_validate_no_special_chars(self):
        """Verifica que contraseñas sin caracteres especiales se rechacen."""
        password = "NoSpecialChars123"
        is_valid, msg = PasswordManager.validate_password_strength(password)
        self.assertFalse(is_valid)
        self.assertIn("especial", msg.lower())
    
    def test_hash_password(self):
        """Verifica la generación de hash de contraseña."""
        password = "TestPass123!"
        hashed = PasswordManager.hash_password(password)
        
        # Hash debe contener algoritmo, salt y hash separados por $
        parts = hashed.split('$')
        self.assertEqual(len(parts), 3)
        self.assertEqual(parts[0], 'sha256')
    
    def test_hash_produces_different_results(self):
        """Verifica que hashlear la misma contraseña produce resultados diferentes (salt diferente)."""
        password = "TestPass123!"
        hash1 = PasswordManager.hash_password(password)
        hash2 = PasswordManager.hash_password(password)
        
        # Hashes diferentes por salt aleatorio
        self.assertNotEqual(hash1, hash2)
    
    def test_verify_correct_password(self):
        """Verifica que una contraseña correcta sea verificada."""
        password = "CorrectPass123!"
        hashed = PasswordManager.hash_password(password)
        
        is_valid = PasswordManager.verify_password(password, hashed)
        self.assertTrue(is_valid)
    
    def test_verify_incorrect_password(self):
        """Verifica que una contraseña incorrecta sea rechazada."""
        password = "CorrectPass123!"
        hashed = PasswordManager.hash_password(password)
        
        is_valid = PasswordManager.verify_password("WrongPass123!", hashed)
        self.assertFalse(is_valid)
    
    def test_generate_random_password(self):
        """Verifica la generación de contraseña aleatoria."""
        password = PasswordManager.generate_random_password(16)
        
        # Debe tener longitud correcta
        self.assertEqual(len(password), 16)
        
        # Debe pasar validación de fortaleza
        is_valid, _ = PasswordManager.validate_password_strength(password)
        self.assertTrue(is_valid)


if __name__ == '__main__':
    unittest.main()
