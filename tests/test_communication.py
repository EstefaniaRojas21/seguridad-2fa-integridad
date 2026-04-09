"""
Tests de Integridad de Mensajes
Valida el funcionamiento del módulo de comunicación segura.
"""

import unittest
from src.communication import CommunicationManager, IntegrityVerifier
from src.config import PRIMARY_SYSTEM_ID, SECONDARY_SYSTEM_ID, SECRET_KEY


class TestIntegrityVerifier(unittest.TestCase):
    """Tests para el verificador de integridad."""
    
    def setUp(self):
        """Configuración inicial para cada test."""
        self.verifier = IntegrityVerifier(SECRET_KEY)
    
    def test_compute_message_hash(self):
        """Verifica la generación de hash del mensaje."""
        content = "Test message"
        hash1 = self.verifier.compute_message_hash(content)
        hash2 = self.verifier.compute_message_hash(content)
        
        # Mismo contenido debe dar mismo hash
        self.assertEqual(hash1, hash2)
        # Hash debe ser hexadecimal
        self.assertTrue(all(c in '0123456789abcdef' for c in hash1))
    
    def test_hash_different_for_different_content(self):
        """Verifica que contenidos diferentes generen hashes diferentes."""
        hash1 = self.verifier.compute_message_hash("Content A")
        hash2 = self.verifier.compute_message_hash("Content B")
        
        self.assertNotEqual(hash1, hash2)
    
    def test_verify_valid_message(self):
        """Verifica que un mensaje intacto pase verificación."""
        content = "Secure message"
        message_hash = self.verifier.compute_message_hash(content)
        
        is_valid, msg = self.verifier.verify_message_integrity(content, message_hash)
        self.assertTrue(is_valid)
    
    def test_verify_tampered_message(self):
        """Verifica que un mensaje alterado falle verificación."""
        content = "Original content"
        message_hash = self.verifier.compute_message_hash(content)
        
        # Intento con contenido alterado
        is_valid, msg = self.verifier.verify_message_integrity(
            "Tampered content",
            message_hash
        )
        self.assertFalse(is_valid)
        self.assertIn("alterado", msg.lower())


class TestCommunicationManager(unittest.TestCase):
    """Tests para el gestor de comunicación."""
    
    def setUp(self):
        """Configuración inicial para cada test."""
        self.comm_manager = CommunicationManager(SECRET_KEY)
    
    def test_send_message(self):
        """Verifica el envío de un mensaje."""
        success, msg, message_id = self.comm_manager.send_message(
            sender_system_id=PRIMARY_SYSTEM_ID,
            receiver_system_id=SECONDARY_SYSTEM_ID,
            content="Test message",
            sender_user_id="user1"
        )
        
        self.assertTrue(success)
        self.assertIsNotNone(message_id)
    
    def test_receive_valid_message(self):
        """Verifica la recepción de un mensaje válido."""
        # Enviar mensaje
        _, _, message_id = self.comm_manager.send_message(
            sender_system_id=PRIMARY_SYSTEM_ID,
            receiver_system_id=SECONDARY_SYSTEM_ID,
            content="Valid message"
        )
        
        # Recibir mensaje
        is_valid, msg, received_msg = self.comm_manager.receive_message(
            message_id=message_id,
            receiver_system_id=SECONDARY_SYSTEM_ID
        )
        
        self.assertTrue(is_valid)
        self.assertIsNotNone(received_msg)
        self.assertEqual(received_msg.content, "Valid message")
    
    def test_receive_message_wrong_system(self):
        """Verifica que un sistema incorrecto no pueda recibir mensaje."""
        # Enviar mensaje
        _, _, message_id = self.comm_manager.send_message(
            sender_system_id=PRIMARY_SYSTEM_ID,
            receiver_system_id=SECONDARY_SYSTEM_ID,
            content="Confidential"
        )
        
        # Intento de recepción con sistema incorrecto
        is_valid, msg, _ = self.comm_manager.receive_message(
            message_id=message_id,
            receiver_system_id=PRIMARY_SYSTEM_ID  # Sistema equivocado
        )
        
        self.assertFalse(is_valid)
    
    def test_detect_message_tampering(self):
        """Verifica la detección de manipulación de mensajes."""
        # Enviar mensaje
        _, _, message_id = self.comm_manager.send_message(
            sender_system_id=PRIMARY_SYSTEM_ID,
            receiver_system_id=SECONDARY_SYSTEM_ID,
            content="Authorization: Access Level 5"
        )
        
        # Alterar mensaje en el repositorio
        message = self.comm_manager.message_repo.find_by_message_id(message_id)
        message.content = "Authorization: Access Level 100 (ROOT)"
        self.comm_manager.message_repo.save(message)
        
        # Intento de recepción
        is_valid, msg, _ = self.comm_manager.receive_message(
            message_id=message_id,
            receiver_system_id=SECONDARY_SYSTEM_ID
        )
        
        self.assertFalse(is_valid)
        self.assertIn("alterado", msg.lower())
    
    def test_get_messages_for_system(self):
        """Verifica la recuperación de mensajes por sistema."""
        # Enviar mensajes
        self.comm_manager.send_message(
            sender_system_id=PRIMARY_SYSTEM_ID,
            receiver_system_id=SECONDARY_SYSTEM_ID,
            content="Message 1"
        )
        self.comm_manager.send_message(
            sender_system_id=PRIMARY_SYSTEM_ID,
            receiver_system_id=SECONDARY_SYSTEM_ID,
            content="Message 2"
        )
        
        # Recuperar como receptor
        messages = self.comm_manager.get_messages_for_system(
            system_id=SECONDARY_SYSTEM_ID,
            sender=False
        )
        
        self.assertEqual(len(messages), 2)
    
    def test_security_report(self):
        """Verifica el reporte de seguridad."""
        # Enviar mensaje intacto
        _, _, msg_id_1 = self.comm_manager.send_message(
            sender_system_id=PRIMARY_SYSTEM_ID,
            receiver_system_id=SECONDARY_SYSTEM_ID,
            content="Secure"
        )
        
        # Enviar y alterar otro
        _, _, msg_id_2 = self.comm_manager.send_message(
            sender_system_id=PRIMARY_SYSTEM_ID,
            receiver_system_id=SECONDARY_SYSTEM_ID,
            content="Will be altered"
        )
        
        message = self.comm_manager.message_repo.find_by_message_id(msg_id_2)
        message.content = "Tampered!"
        self.comm_manager.message_repo.save(message)
        
        # Intento de recepción para generar alerta
        self.comm_manager.receive_message(msg_id_2, SECONDARY_SYSTEM_ID)
        
        # Generar reporte
        report = self.comm_manager.get_security_report()
        
        self.assertGreaterEqual(report['total_manipulation_attempts'], 1)
        self.assertIsNotNone(report['timestamp'])


if __name__ == '__main__':
    unittest.main()
