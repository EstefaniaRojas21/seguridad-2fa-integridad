"""
Inicializador del módulo de comunicación.
Expone las interfaces públicas del sistema de comunicación.
"""

from .communication_manager import CommunicationManager
from .integrity_verifier import IntegrityVerifier
from .message_repository import MessageRepository
from .message_entity import Message

__all__ = [
    'CommunicationManager',
    'IntegrityVerifier',
    'MessageRepository',
    'Message',
]
