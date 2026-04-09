"""
Verificador de Integridad de Mensajes
Implementa algoritmos criptográficos para garantizar integridad de datos.
"""

import hashlib
import hmac
import json
from typing import Tuple, Optional
from src.config import MESSAGE_HASH_ALGORITHM, MESSAGE_EXPIRY_TIME
from datetime import datetime, timedelta


class IntegrityVerifier:
    """
    Verifica la integridad de mensajes usando HMAC-SHA256.
    Garantiza que los mensajes no han sido alterados en tránsito.
    """
    
    def __init__(self, secret_key: str):
        """
        Inicializa el verificador.
        
        Args:
            secret_key: Clave secreta compartida entre sistemas
        """
        self.secret_key = secret_key
        self.hash_algorithm = MESSAGE_HASH_ALGORITHM
    
    def compute_message_hash(self, message_content: str, include_timestamp: str = None) -> str:
        """
        Calcula el hash de un mensaje para verificación de integridad.
        
        Args:
            message_content: Contenido del mensaje
            include_timestamp: Timestamp para incluir en el hash
            
        Returns:
            Hash hexadecimal como string
        """
        # Crear datos a hashear
        if include_timestamp:
            data_to_hash = f"{message_content}|{include_timestamp}"
        else:
            data_to_hash = message_content
        
        # Computar HMAC-SHA256 con clave secreta
        if self.hash_algorithm == 'sha256':
            hash_obj = hmac.new(
                self.secret_key.encode(),
                data_to_hash.encode(),
                hashlib.sha256
            )
            return hash_obj.hexdigest()
        else:
            raise ValueError(f"Algoritmo no soportado: {self.hash_algorithm}")
    
    def verify_message_integrity(self, message_content: str, 
                                message_hash: str, 
                                timestamp_str: str = None) -> Tuple[bool, str]:
        """
        Verifica si la integridad de un mensaje es válida.
        
        Args:
            message_content: Contenido del mensaje
            message_hash: Hash recibido para comparar
            timestamp_str: Timestamp incluido en el hash original
            
        Returns:
            Tupla (es_válido, mensaje)
        """
        try:
            # Computar hash actual
            computed_hash = self.compute_message_hash(message_content, timestamp_str)
            
            # Comparar usando constant-time comparison (previene timing attacks)
            is_valid = hmac.compare_digest(computed_hash, message_hash)
            
            if is_valid:
                return True, "Integridad del mensaje verificada"
            else:
                return False, "¡ALERTA: El mensaje fue alterado o la clave no coincide!"
        
        except Exception as e:
            return False, f"Error verificando integridad: {str(e)}"
    
    def check_message_expiry(self, timestamp_iso: str) -> Tuple[bool, str]:
        """
        Verifica si un mensaje ha expirado.
        
        Args:
            timestamp_iso: Timestamp en formato ISO del mensaje
            
        Returns:
            Tupla (no_expirado, mensaje)
        """
        try:
            message_time = datetime.fromisoformat(timestamp_iso)
            expiry_time = message_time + timedelta(seconds=MESSAGE_EXPIRY_TIME)
            
            if datetime.now() > expiry_time:
                return False, f"Mensaje expirado (válido por {MESSAGE_EXPIRY_TIME} segundos)"
            else:
                return True, "Mensaje dentro del período de validez"
        
        except Exception as e:
            return False, f"Error verificando expiración: {str(e)}"
