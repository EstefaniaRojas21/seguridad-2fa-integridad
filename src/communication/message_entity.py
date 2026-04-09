"""
Entidades de Mensajes - Modelos de datos para comunicación inter-sistemas.
Define la estructura de mensajes y su metadatos.
"""

from dataclasses import dataclass, field
from datetime import datetime
from typing import Optional, Dict, Any
import uuid


@dataclass
class Message:
    """
    Representa un mensaje entre sistemas.
    
    Atributos:
        message_id: Identificador único del mensaje
        sender_system_id: ID del sistema emisor
        receiver_system_id: ID del sistema receptor
        sender_user_id: ID del usuario que envía (para trazabilidad)
        content: Contenido del mensaje
        message_hash: Hash SHA256 del contenido para verificación de integridad
        timestamp: Cuando fue creado el mensaje
        is_verified: Si la integridad fue verificada
        encryption_algorithm: Algoritmo de encriptación usado
        is_encrypted: Si el contenido fue encriptado
    """
    
    sender_system_id: str
    receiver_system_id: str
    content: str
    sender_user_id: Optional[str] = None
    message_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    message_hash: Optional[str] = None
    timestamp: datetime = field(default_factory=datetime.now)
    is_verified: bool = False
    encryption_algorithm: str = 'AES-256-GCM'
    is_encrypted: bool = False
    metadata: Dict[str, Any] = field(default_factory=dict)
    
    def __repr__(self) -> str:
        return f"Message(id={self.message_id}, from={self.sender_system_id}, verified={self.is_verified})"
    
    def to_dict(self) -> dict:
        """Convierte el mensaje a diccionario para serialización."""
        return {
            'message_id': self.message_id,
            'sender_system_id': self.sender_system_id,
            'receiver_system_id': self.receiver_system_id,
            'sender_user_id': self.sender_user_id,
            'content': self.content,
            'message_hash': self.message_hash,
            'timestamp': self.timestamp.isoformat() if self.timestamp else None,
            'is_verified': self.is_verified,
            'encryption_algorithm': self.encryption_algorithm,
            'is_encrypted': self.is_encrypted,
            'metadata': self.metadata,
        }
    
    @staticmethod
    def from_dict(data: dict) -> 'Message':
        """Crea un mensaje desde un diccionario."""
        return Message(
            message_id=data.get('message_id', str(uuid.uuid4())),
            sender_system_id=data['sender_system_id'],
            receiver_system_id=data['receiver_system_id'],
            sender_user_id=data.get('sender_user_id'),
            content=data['content'],
            message_hash=data.get('message_hash'),
            timestamp=datetime.fromisoformat(data['timestamp']) if isinstance(data.get('timestamp'), str) else data.get('timestamp', datetime.now()),
            is_verified=data.get('is_verified', False),
            encryption_algorithm=data.get('encryption_algorithm', 'AES-256-GCM'),
            is_encrypted=data.get('is_encrypted', False),
            metadata=data.get('metadata', {}),
        )
