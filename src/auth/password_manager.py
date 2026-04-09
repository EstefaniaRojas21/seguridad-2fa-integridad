"""
Gestor de Contraseñas - Manejo seguro de contraseñas con hash y validación.
Implementa mejores prácticas de seguridad para almacenamiento de contraseñas.
"""

import hashlib
import secrets
import re
from typing import Tuple
from src.config import (
    PASSWORD_MIN_LENGTH,
    PASSWORD_REQUIRE_UPPERCASE,
    PASSWORD_REQUIRE_NUMBERS,
    PASSWORD_REQUIRE_SPECIAL,
    PASSWORD_HASH_ALGORITHM,
)


class PasswordManager:
    """
    Gestiona la seguridad de contraseñas.
    - Validación de fortaleza
    - Hash seguro con salt
    - Verificación de contraseñas
    """
    
    @staticmethod
    def validate_password_strength(password: str) -> Tuple[bool, str]:
        """
        Valida la fortaleza de una contraseña según políticas configuradas.
        
        Args:
            password: Contraseña a validar
            
        Returns:
            Tupla (es_válida, mensaje_error)
        """
        errors = []
        
        # Validar longitud mínima
        if len(password) < PASSWORD_MIN_LENGTH:
            errors.append(f"Mínimo {PASSWORD_MIN_LENGTH} caracteres")
        
        # Validar mayúsculas
        if PASSWORD_REQUIRE_UPPERCASE and not re.search(r'[A-Z]', password):
            errors.append("Debe contener al menos una mayúscula")
        
        # Validar números
        if PASSWORD_REQUIRE_NUMBERS and not re.search(r'[0-9]', password):
            errors.append("Debe contener al menos un número")
        
        # Validar caracteres especiales
        if PASSWORD_REQUIRE_SPECIAL and not re.search(r'[!@#$%^&*()_+\-=\[\]{};:\'",.<>?/\\|`~]', password):
            errors.append("Debe contener al menos un carácter especial")
        
        if errors:
            return False, "; ".join(errors)
        
        return True, "Contraseña valida"
    
    @staticmethod
    def hash_password(password: str) -> str:
        """
        Genera un hash seguro de la contraseña con salt.
        
        Args:
            password: Contraseña en texto plano
            
        Returns:
            Hash seguro con formato: algoritmo$salt$hash
        """
        # Generar salt aleatorio
        salt = secrets.token_hex(32)
        
        # Generar hash
        if PASSWORD_HASH_ALGORITHM == 'sha256':
            hash_obj = hashlib.sha256((salt + password).encode())
            password_hash = hash_obj.hexdigest()
        else:
            raise ValueError(f"Algoritmo de hash no soportado: {PASSWORD_HASH_ALGORITHM}")
        
        # Retornar formato: algoritmo$salt$hash
        return f"{PASSWORD_HASH_ALGORITHM}${salt}${password_hash}"
    
    @staticmethod
    def verify_password(password: str, password_hash: str) -> bool:
        """
        Verifica una contraseña contra su hash almacenado.
        
        Args:
            password: Contraseña en texto plano a verificar
            password_hash: Hash almacenado en formato algoritmo$salt$hash
            
        Returns:
            True si la contraseña es correcta, False en caso contrario
        """
        try:
            # Parsear el hash almacenado
            parts = password_hash.split('$')
            if len(parts) != 3:
                return False
            
            algorithm, salt, stored_hash = parts
            
            # Regenerar hash con el salt almacenado
            if algorithm == 'sha256':
                hash_obj = hashlib.sha256((salt + password).encode())
                computed_hash = hash_obj.hexdigest()
            else:
                return False
            
            # Comparar usando constant-time comparison para evitar timing attacks
            return secrets.compare_digest(computed_hash, stored_hash)
        
        except Exception:
            return False
    
    @staticmethod
    def generate_random_password(length: int = 16) -> str:
        """
        Genera una contraseña aleatoria segura.
        
        Args:
            length: Longitud de la contraseña
            
        Returns:
            Contraseña aleatoria que cumple con políticas de seguridad
        """
        import string
        
        # Garantizar que cumpla con requisitos
        chars = string.ascii_letters + string.digits + "!@#$%^&*()_+-=[]{}:;'\"<>,.?/\\"
        
        while True:
            password = ''.join(secrets.choice(chars) for _ in range(length))
            is_valid, _ = PasswordManager.validate_password_strength(password)
            if is_valid:
                return password
