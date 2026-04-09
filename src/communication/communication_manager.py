"""
Gestor de Comunicación Inter-Sistemas
Orquesta el envío y recepción de mensajes con verificación de integridad.
"""

import logging
from typing import Tuple, Optional, List
from datetime import datetime
from .message_entity import Message
from .message_repository import MessageRepository
from .integrity_verifier import IntegrityVerifier
from src.config import PRIMARY_SYSTEM_ID, SECONDARY_SYSTEM_ID


class CommunicationManager:
    """
    Gestor centralizado de comunicación entre sistemas.
    Implementa:
    - Envío seguro de mensajes
    - Verificación de integridad
    - Rechazo de mensajes alterados
    - Registro de auditoría
    
    Arquitectura:
    [Sistema Primario] <--> [CommunicationManager] <--> [Sistema Secundario]
                              - Integridad
                              - Auditoría
                              - Trazabilidad
    """
    
    def __init__(self, secret_key: str):
        """
        Inicializa el gestor de comunicación.
        
        Args:
            secret_key: Clave compartida entre sistemas para HMAC
        """
        self.message_repo = MessageRepository()
        self.integrity_verifier = IntegrityVerifier(secret_key)
        self.secret_key = secret_key
        
        # Registro de intentos maliciosos
        self.manipulation_attempts = []
        
        # Configurar logging
        self.logger = logging.getLogger(__name__)
    
    # ========================================================================
    # ENVÍO DE MENSAJES
    # ========================================================================
    
    def send_message(self, sender_system_id: str, receiver_system_id: str,
                    content: str, sender_user_id: Optional[str] = None) -> Tuple[bool, str, Optional[str]]:
        """
        Envía un mensaje entre sistemas con integridad garantizada.
        
        Args:
            sender_system_id: ID del sistema emisor
            receiver_system_id: ID del sistema receptor
            content: Contenido del mensaje
            sender_user_id: ID del usuario emisor (para auditoría)
            
        Returns:
            Tupla (éxito, mensaje, message_id)
        """
        try:
            # Crear mensaje
            message = Message(
                sender_system_id=sender_system_id,
                receiver_system_id=receiver_system_id,
                content=content,
                sender_user_id=sender_user_id,
                timestamp=datetime.now()
            )
            
            # Generar hash del mensaje para integridad
            message.message_hash = self.integrity_verifier.compute_message_hash(
                message.content,
                message.timestamp.isoformat()
            )
            
            # Guardar en repositorio
            if self.message_repo.save(message):
                self.logger.info(
                    f"Mensaje enviado: {message.message_id} "
                    f"de {sender_system_id} a {receiver_system_id}"
                )
                return True, "Mensaje enviado exitosamente", message.message_id
            else:
                return False, "Error al guardar mensaje", None
        
        except Exception as e:
            self.logger.error(f"Error en envío de mensaje: {e}")
            return False, f"Error: {str(e)}", None
    
    # ========================================================================
    # RECEPCIÓN Y VERIFICACIÓN DE MENSAJES
    # ========================================================================
    
    def receive_message(self, message_id: str, receiver_system_id: str) -> Tuple[bool, str, Optional[Message]]:
        """
        Recibe y verifica un mensaje.
        
        Args:
            message_id: ID del mensaje a recibir
            receiver_system_id: ID del sistema receptor
            
        Returns:
            Tupla (es_válido, mensaje, Message o None)
        """
        # Buscar mensaje
        message = self.message_repo.find_by_message_id(message_id)
        if not message:
            return False, "Mensaje no encontrado", None
        
        # Verificar que el sistema receptor es correcto
        if message.receiver_system_id != receiver_system_id:
            self.logger.warning(
                f"Intento de acceso no autorizado: {receiver_system_id} "
                f"intentó acceder a mensaje para {message.receiver_system_id}"
            )
            return False, "Este mensaje no es para su sistema", None
        
        # VERIFICACIÓN DE INTEGRIDAD
        is_valid, integrity_msg = self.integrity_verifier.verify_message_integrity(
            message.content,
            message.message_hash,
            message.timestamp.isoformat()
        )
        
        if not is_valid:
            # ¡Detección de alteración!
            self._log_manipulation_attempt(message_id, receiver_system_id)
            self.logger.error(f"¡ALERTA DE SEGURIDAD! Alteración de mensaje detectada: {message_id}")
            return False, "¡ALERTA: El mensaje fue alterado! No se procesa.", None
        
        # VERIFICACIÓN DE EXPIRACIÓN
        is_not_expired, expiry_msg = self.integrity_verifier.check_message_expiry(
            message.timestamp.isoformat()
        )
        
        if not is_not_expired:
            self.logger.warning(f"Mensaje expirado: {message_id}")
            return False, f"Mensaje expirado: {expiry_msg}", None
        
        # Marcar como verificado
        message.is_verified = True
        self.message_repo.mark_as_verified(message_id)
        
        self.logger.info(f"Mensaje verificado exitosamente: {message_id}")
        return True, "Mensaje íntegro y aceptado", message
    
    def process_received_message(self, message_id: str, receiver_system_id: str) -> Tuple[bool, str, Optional[dict]]:
        """
        Procesa un mensaje recibido de forma segura.
        
        Args:
            message_id: ID del mensaje
            receiver_system_id: ID del sistema receptor
            
        Returns:
            Tupla (éxito, mensaje, contenido_procesado o None)
        """
        is_valid, verification_msg, message = self.receive_message(message_id, receiver_system_id)
        
        if not is_valid:
            return False, verification_msg, None
        
        # Procesar contenido del mensaje
        try:
            # En caso real, aquí iría la lógica de negocio específica
            processed_data = {
                'message_id': message.message_id,
                'content': message.content,
                'sender': message.sender_system_id,
                'verified_at': datetime.now().isoformat(),
                'integrity_verified': True
            }
            
            self.logger.info(f"Mensaje procesado: {message_id}")
            return True, "Mensaje procesado exitosamente", processed_data
        
        except Exception as e:
            self.logger.error(f"Error procesando mensaje: {e}")
            return False, f"Error procesando: {str(e)}", None
    
    # ========================================================================
    # CONSULTA DE MENSAJES
    # ========================================================================
    
    def get_messages_for_system(self, system_id: str, sender: bool = False) -> List[Message]:
        """
        Obtiene mensajes para un sistema.
        
        Args:
            system_id: ID del sistema
            sender: True si busca como emisor, False como receptor
            
        Returns:
            Lista de mensajes
        """
        if sender:
            return self.message_repo.find_by_sender_system(system_id)
        else:
            return self.message_repo.find_by_receiver_system(system_id)
    
    def get_unverified_messages_for_system(self, system_id: str) -> List[Message]:
        """Obtiene mensajes sin verificar para un sistema."""
        all_unverified = self.message_repo.get_unverified_messages()
        return [m for m in all_unverified if m.receiver_system_id == system_id]
    
    # ========================================================================
    # SEGURIDAD Y AUDITORÍA
    # ========================================================================
    
    def _log_manipulation_attempt(self, message_id: str, system_id: str) -> None:
        """Registra un intento de manipulación de mensaje."""
        attempt = {
            'message_id': message_id,
            'system_id': system_id,
            'timestamp': datetime.now().isoformat(),
            'severity': 'CRITICAL'
        }
        self.manipulation_attempts.append(attempt)
        
        # TODO: Aquí iría alertas a administradores
        self.logger.critical(
            f"INTENTO DE ALTERACIÓN DE MENSAJE - ID: {message_id}, Sistema: {system_id}"
        )
    
    def get_security_report(self) -> dict:
        """Genera reporte de seguridad con intentos de manipulación."""
        return {
            'timestamp': datetime.now().isoformat(),
            'total_manipulation_attempts': len(self.manipulation_attempts),
            'attempts': self.manipulation_attempts,
            'total_messages': len(self.message_repo.get_all_messages()),
            'verified_messages': len([m for m in self.message_repo.get_all_messages() if m.is_verified]),
        }
