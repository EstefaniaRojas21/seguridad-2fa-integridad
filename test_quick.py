"""
Script de Prueba Rápida del Sistema
Valida que todos los componentes funcionen correctamente.
"""

import sys
import os
import shutil
from datetime import datetime

# Agregar src al path
sys.path.insert(0, os.path.abspath('.'))

def cleanup_data():
    """Limpia datos de pruebas anteriores."""
    if os.path.exists('data'):
        shutil.rmtree('data')
    if os.path.exists('logs'):
        shutil.rmtree('logs')
    os.makedirs('data', exist_ok=True)
    os.makedirs('logs', exist_ok=True)

def test_imports():
    """Prueba que todos los módulos se importen correctamente."""
    print("\n" + "="*60)
    print("VALIDANDO IMPORTACIONES")
    print("="*60)
    
    try:
        print("\n1. Importando módulo de autenticación...", end=" ")
        from src.auth import (
            AuthenticationManager, PasswordManager, 
            TwoFactorAuthenticator, UserRepository
        )
        print("✓")
        
        print("2. Importando módulo de comunicación...", end=" ")
        from src.communication import (
            CommunicationManager, IntegrityVerifier,
            MessageRepository
        )
        print("✓")
        
        print("3. Importando configuración...", end=" ")
        from src.config import (
            PASSWORD_MIN_LENGTH, TWO_FA_ENABLE, MESSAGE_HASH_ALGORITHM
        )
        print("✓")
        
        print("\n✓ Todas las importaciones exitosas")
        return True
    
    except Exception as e:
        print(f"\n✗ Error en importación: {e}")
        return False


def test_password_manager():
    """Prueba el gestor de contraseñas."""
    print("\n" + "="*60)
    print("PRUEBA: Password Manager")
    print("="*60)
    
    try:
        from src.auth.password_manager import PasswordManager
        
        # Test 1: Validación de fortaleza
        print("\n1. Validando contraseña fuerte...", end=" ")
        is_valid, msg = PasswordManager.validate_password_strength("SecurePass123!")
        assert is_valid, msg
        print("✓")
        
        # Test 2: Hash y verificación
        print("2. Hasheando contraseña...", end=" ")
        hashed = PasswordManager.hash_password("MyPass456!")
        assert '$' in hashed, "Hash no tiene formato correcto"
        print("✓")
        
        print("3. Verificando contraseña...", end=" ")
        is_valid = PasswordManager.verify_password("MyPass456!", hashed)
        assert is_valid, "Verificación de contraseña falló"
        print("✓")
        
        print("\n✓ Password Manager funciona correctamente")
        return True
    
    except Exception as e:
        print(f"\n✗ Error: {e}")
        return False


def test_authentication():
    """Prueba el gestor de autenticación."""
    print("\n" + "="*60)
    print("PRUEBA: Authentication Manager")
    print("="*60)
    
    try:
        from src.auth import AuthenticationManager
        
        auth = AuthenticationManager()
        
        # Test 1: Registro
        print("\n1. Registrando usuario...", end=" ")
        success, msg = auth.register_user(
            username="testuser",
            email="test@example.com",
            password="SecureTest123!",
            enable_2fa=False
        )
        assert success, msg
        print("✓")
        
        # Test 2: Validar credenciales
        print("2. Validando credenciales...", end=" ")
        is_valid, msg, user_id = auth.validate_credentials("testuser", "SecureTest123!")
        assert is_valid, msg
        print("✓")
        
        # Test 3: Crear sesión
        print("3. Creando sesión...", end=" ")
        session_id = auth.create_session(user_id)
        assert session_id is not None
        print("✓")
        
        # Test 4: Validar sesión
        print("4. Validando sesión...", end=" ")
        is_valid, returned_user_id = auth.is_session_valid(session_id)
        assert is_valid and returned_user_id == user_id
        print("✓")
        
        print("\n✓ Authentication Manager funciona correctamente")
        return True
    
    except Exception as e:
        print(f"\n✗ Error: {e}")
        return False


def test_2fa():
    """Prueba el autenticador 2FA."""
    print("\n" + "="*60)
    print("PRUEBA: Two-Factor Authentication (TOTP)")
    print("="*60)
    
    try:
        import pyotp
        from src.auth.two_factor_authenticator import TwoFactorAuthenticator
        
        totp_auth = TwoFactorAuthenticator()
        
        # Test 1: Generar secreto
        print("\n1. Generando secreto TOTP...", end=" ")
        secret = totp_auth.generate_secret()
        assert secret is not None and len(secret) > 0
        print("✓")
        
        # Test 2: Generar URI QR
        print("2. Generando URI de provisioning...", end=" ")
        uri = totp_auth.get_totp_provisioning_uri(secret, "testuser")
        assert "otpauth://totp/" in uri
        print("✓")
        
        # Test 3: Verificar código TOTP
        print("3. Verificando código TOTP válido...", end=" ")
        totp = pyotp.TOTP(secret)
        code = totp.now()
        is_valid = totp_auth.verify_totp(secret, code)
        assert is_valid
        print("✓")
        
        # Test 4: Rechazar código inválido
        print("4. Rechazando código TOTP inválido...", end=" ")
        is_valid = totp_auth.verify_totp(secret, "000000")
        assert not is_valid
        print("✓")
        
        print("\n✓ Two-Factor Authentication funciona correctamente")
        return True
    
    except Exception as e:
        print(f"\n✗ Error: {e}")
        return False


def test_integrity_verifier():
    """Prueba el verificador de integridad."""
    print("\n" + "="*60)
    print("PRUEBA: Integrity Verifier (HMAC-SHA256)")
    print("="*60)
    
    try:
        from src.communication.integrity_verifier import IntegrityVerifier
        
        verifier = IntegrityVerifier("secret_key_test")
        
        # Test 1: Calcular hash
        print("\n1. Calculando HMAC-SHA256...", end=" ")
        msg_hash = verifier.compute_message_hash("Test message")
        assert msg_hash is not None and len(msg_hash) == 64  # SHA256 = 64 chars hex
        print("✓")
        
        # Test 2: Verificar integridad válida
        print("2. Verificando mensaje íntegro...", end=" ")
        is_valid, msg = verifier.verify_message_integrity("Test message", msg_hash)
        assert is_valid
        print("✓")
        
        # Test 3: Rechazar mensaje alterado
        print("3. Detectando mensaje alterado...", end=" ")
        is_valid, msg = verifier.verify_message_integrity("Altered message", msg_hash)
        assert not is_valid
        print("✓")
        
        print("\n✓ Integrity Verifier funciona correctamente")
        return True
    
    except Exception as e:
        print(f"\n✗ Error: {e}")
        return False


def test_communication():
    """Prueba el gestor de comunicación."""
    print("\n" + "="*60)
    print("PRUEBA: Communication Manager")
    print("="*60)
    
    try:
        from src.communication import CommunicationManager
        
        comm = CommunicationManager("shared_secret")
        
        # Test 1: Enviar mensaje
        print("\n1. Enviando mensaje...", end=" ")
        success, msg, msg_id = comm.send_message(
            sender_system_id="SYSTEM_A",
            receiver_system_id="SYSTEM_B",
            content="Test message"
        )
        assert success and msg_id is not None
        print("✓")
        
        # Test 2: Recibir mensaje íntegro
        print("2. Recibiendo mensaje íntegro...", end=" ")
        is_valid, msg, received = comm.receive_message(msg_id, "SYSTEM_B")
        assert is_valid and received is not None
        print("✓")
        
        # Test 3: Detectar alteración
        print("3. Detectando alteración de mensaje...", end=" ")
        success, msg, msg_id2 = comm.send_message(
            sender_system_id="SYSTEM_A",
            receiver_system_id="SYSTEM_B",
            content="Important data"
        )
        assert success, f"Falló al enviar mensaje: {msg}"
        
        # Obtener mensaje original antes de alterarlo
        message = comm.message_repo.find_by_message_id(msg_id2)
        assert message is not None, f"Mensaje {msg_id2} no encontrado"
        original_hash = message.message_hash
        original_content = message.content
        
        # Alterar mensaje en el repositorio
        message.content = "Hacked data"
        comm.message_repo.save(message)
        
        # Verificar que el hash NO fue recalculado (sigue siendo el del original)
        message_after_save = comm.message_repo.find_by_message_id(msg_id2)
        assert message_after_save.message_hash == original_hash, "Hash fue alterado involuntariamente"
        assert message_after_save.content == "Hacked data", "Contenido no fue guardado correctamente"
        
        # Intento de recepción - debe fallar porque hash no coincide
        is_valid, check_msg, _ = comm.receive_message(msg_id2, "SYSTEM_B")
        if is_valid:
            raise Exception(f"ERROR: El mensaje alterado fue aceptado. Hash original: {original_hash}, Hash del contenido alterado: {comm.integrity_verifier.compute_message_hash(message_after_save.content, message_after_save.timestamp.isoformat())}")
        print("✓")
        
        print("\n✓ Communication Manager funciona correctamente")
        return True
    
    except Exception as e:
        print(f"\n✗ Error: {e}")
        return False


def main():
    """Ejecuta todas las pruebas."""
    # Limpiar datos de ejecuciones anteriores
    cleanup_data()
    
    print("\n" + "█"*60)
    print("█" + " PRUEBAS DEL SISTEMA DE SEGURIDAD ".center(58) + "█")
    print("█"*60)
    
    tests = [
        ("Importaciones", test_imports),
        ("Password Manager", test_password_manager),
        ("Authentication Manager", test_authentication),
        ("Two-Factor Auth (TOTP)", test_2fa),
        ("Integrity Verifier", test_integrity_verifier),
        ("Communication Manager", test_communication),
    ]
    
    results = []
    
    for test_name, test_func in tests:
        try:
            result = test_func()
            results.append((test_name, result))
        except Exception as e:
            print(f"\n✗ Error inesperado en {test_name}: {e}")
            results.append((test_name, False))
    
    # Resumen
    print("\n" + "="*60)
    print("RESUMEN DE PRUEBAS")
    print("="*60)
    
    passed = sum(1 for _, result in results if result)
    total = len(results)
    
    for test_name, result in results:
        status = "✓ PASÓ" if result else "✗ FALLÓ"
        print(f"{test_name:.<40} {status}")
    
    print(f"\nTotal: {passed}/{total} pruebas pasadas")
    
    if passed == total:
        print("\n" + "█"*60)
        print("█" + " ¡TODAS LAS PRUEBAS PASARON! ".center(58) + "█")
        print("█"*60)
        print("\nPuede ejecutar: python src/main.py")
        return 0
    else:
        print("\n" + "█"*60)
        print("█" + " ALGUNAS PRUEBAS FALLARON ".center(58) + "█")
        print("█"*60)
        return 1


if __name__ == '__main__':
    sys.exit(main())
