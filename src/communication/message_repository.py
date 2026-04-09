"""
Repositorio de Mensajes - Persistencia y recuperación de mensajes.
Mantiene registro de todos los mensajes para auditoría.
"""

import json
import os
from typing import List, Optional
from datetime import datetime
from .message_entity import Message
from src.config import MESSAGES_STORAGE_FILE


class MessageRepository:
    """
    Repositorio para almacenar y recuperar mensajes.
    Implementa patrón Repository para abstraer la persistencia.
    """
    
    def __init__(self, storage_file: str = MESSAGES_STORAGE_FILE):
        """Inicializa el repositorio."""
        self.storage_file = storage_file
        self._ensure_storage_file_exists()
    
    def _ensure_storage_file_exists(self) -> None:
        """Crea el archivo de almacenamiento si no existe."""
        os.makedirs(os.path.dirname(self.storage_file), exist_ok=True)
        if not os.path.exists(self.storage_file):
            with open(self.storage_file, 'w') as f:
                json.dump([], f)
    
    def save(self, message: Message) -> bool:
        """
        Guarda un mensaje en el repositorio (crea o actualiza).
        
        Args:
            message: Mensaje a guardar
            
        Returns:
            True si se guardó exitosamente
        """
        try:
            messages = self._load_all_raw()
            
            # Buscar si el mensaje ya existe
            message_index = next(
                (i for i, m in enumerate(messages) if m['message_id'] == message.message_id),
                None
            )
            
            if message_index is not None:
                # Actualizar mensaje existente
                messages[message_index] = message.to_dict()
            else:
                # Agregar nuevo mensaje
                messages.append(message.to_dict())
            
            with open(self.storage_file, 'w') as f:
                json.dump(messages, f, indent=2)
            
            return True
        except Exception as e:
            print(f"Error al guardar mensaje: {e}")
            return False
    
    def find_by_message_id(self, message_id: str) -> Optional[Message]:
        """Busca un mensaje por su ID."""
        messages = self._load_all_raw()
        msg_data = next(
            (m for m in messages if m['message_id'] == message_id),
            None
        )
        return Message.from_dict(msg_data) if msg_data else None
    
    def find_by_sender_system(self, system_id: str) -> List[Message]:
        """Obtiene todos los mensajes de un sistema emisor."""
        messages = self._load_all_raw()
        return [
            Message.from_dict(m) for m in messages 
            if m['sender_system_id'] == system_id
        ]
    
    def find_by_receiver_system(self, system_id: str) -> List[Message]:
        """Obtiene todos los mensajes para un sistema receptor."""
        messages = self._load_all_raw()
        return [
            Message.from_dict(m) for m in messages 
            if m['receiver_system_id'] == system_id
        ]
    
    def find_by_user(self, user_id: str) -> List[Message]:
        """Obtiene todos los mensajes de un usuario específico."""
        messages = self._load_all_raw()
        return [
            Message.from_dict(m) for m in messages 
            if m.get('sender_user_id') == user_id
        ]
    
    def get_unverified_messages(self) -> List[Message]:
        """Obtiene todos los mensajes sin verificar."""
        messages = self._load_all_raw()
        return [
            Message.from_dict(m) for m in messages 
            if not m['is_verified']
        ]
    
    def get_all_messages(self) -> List[Message]:
        """Obtiene todos los mensajes."""
        messages = self._load_all_raw()
        return [Message.from_dict(m) for m in messages]
    
    def mark_as_verified(self, message_id: str) -> bool:
        """Marca un mensaje como verificado."""
        try:
            messages = self._load_all_raw()
            for msg in messages:
                if msg['message_id'] == message_id:
                    msg['is_verified'] = True
                    break
            
            with open(self.storage_file, 'w') as f:
                json.dump(messages, f, indent=2)
            
            return True
        except Exception as e:
            print(f"Error marcando mensaje como verificado: {e}")
            return False
    
    def delete_message(self, message_id: str) -> bool:
        """Elimina un mensaje."""
        try:
            messages = self._load_all_raw()
            messages = [m for m in messages if m['message_id'] != message_id]
            
            with open(self.storage_file, 'w') as f:
                json.dump(messages, f, indent=2)
            
            return True
        except Exception as e:
            print(f"Error eliminando mensaje: {e}")
            return False
    
    def _load_all_raw(self) -> List[dict]:
        """Carga todos los mensajes como diccionarios."""
        try:
            with open(self.storage_file, 'r') as f:
                return json.load(f)
        except (json.JSONDecodeError, FileNotFoundError):
            return []
