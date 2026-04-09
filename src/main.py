"""
Aplicación Principal - Demostración del Sistema de Autenticación 2FA e Integridad
Escenarios de prueba para todos los requisitos funcionales.
"""

import sys
import os
import logging
from datetime import datetime

# Agregar parent directory al path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from src.auth import AuthenticationManager
from src.communication import CommunicationManager
from src.config import (
    PRIMARY_SYSTEM_ID, SECONDARY_SYSTEM_ID,
    LOG_LEVEL, LOG_FILE, ENABLE_AUDIT_LOG, AUDIT_LOG_FILE,
    SECRET_KEY
)

# ============================================================================
# CONFIGURACIÓN DE LOGGING
# ============================================================================

def setup_logging():
    """Configura el sistema de logging."""
    os.makedirs('logs', exist_ok=True)
    
    log_format = '[%(asctime)s] %(levelname)-8s [%(name)s] %(message)s'
    
    # Root logger
    logging.basicConfig(
        level=LOG_LEVEL,
        format=log_format,
        handlers=[
            logging.FileHandler(LOG_FILE),
            logging.StreamHandler()
        ]
    )
    
    # Logger de auditoría
    if ENABLE_AUDIT_LOG:
        audit_logger = logging.getLogger('audit')
        handler = logging.FileHandler(AUDIT_LOG_FILE)
        handler.setFormatter(logging.Formatter(log_format))
        audit_logger.addHandler(handler)


# ============================================================================
# DEMOSTRACIÓN DE AUTENTICACIÓN 2FA
# ============================================================================

def demo_authentication():
    """Demuestra el flujo de autenticación con 2FA."""
    print("\n" + "="*80)
    print("DEMOSTRACIÓN 1: AUTENTICACIÓN CON DOS PASOS (2FA)")
    print("="*80)
    
    auth_manager = AuthenticationManager()
    
    # ========================================================================
    # ESCENARIO 1: Registro e inicio de sesión exitoso con 2FA correcto
    # ========================================================================
    print("\n[ESCENARIO 1] Credenciales y 2FA correctos → Acceso permitido")
    print("-" * 80)
    
    # Registrar usuario
    print("\n1. Registrando usuario...")
    success, msg = auth_manager.register_user(
        username="usuario_valido",
        email="usuario@example.com",
        password="SecurePass123!",
        enable_2fa=True
    )
    print(f"   ✓ {msg}" if success else f"   ✗ {msg}")
    
    if success:
        # Obtener usuario para verificar 2FA
        user = auth_manager.user_repo.find_by_username("usuario_valido")
        print(f"\n2. Usuario registrado con 2FA habilitado")
        print(f"   - Secreto TOTP almacenado: {user.two_fa_secret[:10]}...")
        
        # Validar credenciales
        print(f"\n3. Validando credenciales (usuario/contraseña)...")
        is_valid, msg, user_id = auth_manager.validate_credentials(
            "usuario_valido",
            "SecurePass123!"
        )
        print(f"   ✓ {msg}" if is_valid else f"   ✗ {msg}")
        
        if is_valid:
            # Iniciar 2FA
            print(f"\n4. Iniciando desafío 2FA...")
            success_2fa, msg_2fa, qr_uri = auth_manager.initiate_2fa_challenge(user_id)
            print(f"   ✓ {msg_2fa}" if success_2fa else f"   ✗ {msg_2fa}")
            
            if success_2fa and qr_uri:
                print(f"   → QR Code URI: {qr_uri[:50]}...")
            
            # Verificar 2FA
            print(f"\n5. Verificando código TOTP...")
            # Generar código TOTP válido
            import pyotp
            totp = pyotp.TOTP(user.two_fa_secret)
            valid_code = totp.now()
            
            is_2fa_valid, msg_2fa_verify = auth_manager.verify_2fa_code(user_id, valid_code)
            print(f"   ✓ {msg_2fa_verify}" if is_2fa_valid else f"   ✗ {msg_2fa_verify}")
            
            if is_2fa_valid:
                # Crear sesión
                print(f"\n6. Creando sesión autenticada...")
                session_id = auth_manager.create_session(user_id, two_fa_verified=True)
                print(f"   ✓ Sesión creada: {session_id[:20]}...")
                
                # Verificar sesión
                is_session_valid, authenticated_user_id = auth_manager.is_session_valid(session_id)
                print(f"\n7. Verificando sesión...")
                print(f"   ✓ Sesión válida" if is_session_valid else f"   ✗ Sesión inválida")
    
    # ========================================================================
    # ESCENARIO 2: Credenciales incorrectas
    # ========================================================================
    print("\n\n[ESCENARIO 2] Credenciales incorrectas → Acceso denegado")
    print("-" * 80)
    
    print("\n1. Registrando usuario...")
    success, msg = auth_manager.register_user(
        username="usuario_invalido",
        email="invalido@example.com",
        password="AnotherPass456!",
        enable_2fa=False
    )
    print(f"   ✓ {msg}" if success else f"   ✗ {msg}")
    
    print("\n2. Intento con contraseña incorrecta...")
    is_valid, msg, _ = auth_manager.validate_credentials(
        "usuario_invalido",
        "WrongPassword123"
    )
    print(f"   ✗ {msg}" if not is_valid else f"   ✓ {msg}")
    
    # ========================================================================
    # ESCENARIO 3: 2FA incorrecto
    # ========================================================================
    print("\n\n[ESCENARIO 3] Método 2FA incorrecto → Acceso denegado")
    print("-" * 80)
    
    print("\n1. Validando credenciales existentes...")
    is_valid, msg, user_id = auth_manager.validate_credentials(
        "usuario_valido",
        "SecurePass123!"
    )
    print(f"   ✓ {msg}" if is_valid else f"   ✗ {msg}")
    
    if is_valid:
        print("\n2. Iniciando desafío 2FA...")
        success_2fa, msg_2fa, _ = auth_manager.initiate_2fa_challenge(user_id)
        print(f"   ✓ {msg_2fa}" if success_2fa else f"   ✗ {msg_2fa}")
        
        print("\n3. Intento con código 2FA incorrecto...")
        is_2fa_valid, msg = auth_manager.verify_2fa_code(user_id, "000000")
        print(f"   ✗ {msg}" if not is_2fa_valid else f"   ✓ {msg}")


# ============================================================================
# DEMOSTRACIÓN DE INTEGRIDAD DE MENSAJES
# ============================================================================

def demo_message_integrity():
    """Demuestra el flujo de envío y verificación de integridad."""
    print("\n\n" + "="*80)
    print("DEMOSTRACIÓN 2: INTEGRIDAD DE MENSAJES ENTRE SISTEMAS")
    print("="*80)
    
    comm_manager = CommunicationManager(SECRET_KEY)
    
    # ========================================================================
    # ESCENARIO 1: Mensaje íntegro → Aceptado
    # ========================================================================
    print("\n[ESCENARIO 1] Mensaje íntegro → Aceptado")
    print("-" * 80)
    
    print("\n1. Enviando mensaje desde Sistema Principal...")
    success, msg, message_id = comm_manager.send_message(
        sender_system_id=PRIMARY_SYSTEM_ID,
        receiver_system_id=SECONDARY_SYSTEM_ID,
        content="Información confidencial: transferencia de 50000 USD",
        sender_user_id="user123"
    )
    print(f"   ✓ {msg}" if success else f"   ✗ {msg}")
    
    if success:
        print(f"\n2. Recibiendo mensaje en Sistema Secundario...")
        is_valid, verify_msg, received_msg = comm_manager.receive_message(
            message_id=message_id,
            receiver_system_id=SECONDARY_SYSTEM_ID
        )
        print(f"   ✓ {verify_msg}" if is_valid else f"   ✗ {verify_msg}")
        
        if is_valid:
            print(f"\n3. Procesando mensaje verificado...")
            success_proc, proc_msg, data = comm_manager.process_received_message(
                message_id=message_id,
                receiver_system_id=SECONDARY_SYSTEM_ID
            )
            print(f"   ✓ {proc_msg}" if success_proc else f"   ✗ {proc_msg}")
            if data:
                print(f"   - Contenido: {data['content']}")
    
    # ========================================================================
    # ESCENARIO 2: Mensaje alterado → Rechazado
    # ========================================================================
    print("\n\n[ESCENARIO 2] Mensaje alterado → Rechazado (¡ALERTA DE SEGURIDAD!)")
    print("-" * 80)
    
    print("\n1. Enviando mensaje desde Sistema Principal...")
    success, msg, message_id = comm_manager.send_message(
        sender_system_id=PRIMARY_SYSTEM_ID,
        receiver_system_id=SECONDARY_SYSTEM_ID,
        content="Autorización: acceso nivel 5",
        sender_user_id="user456"
    )
    print(f"   ✓ {msg}" if success else f"   ✗ {msg}")
    
    if success:
        print(f"\n2. ¡ATAQUE! Interceptando y alterando mensaje...")
        # Obtener el mensaje y alterar su contenido
        stored_msg = comm_manager.message_repo.find_by_message_id(message_id)
        print(f"   - Contenido original: {stored_msg.content}")
        
        # Simular alteración
        stored_msg.content = "Autorización: acceso nivel 100 (root)"
        comm_manager.message_repo.save(stored_msg)
        print(f"   - Contenido alterado: {stored_msg.content}")
        
        print(f"\n3. Sistema receptor intentando procesar...")
        is_valid, verify_msg, data = comm_manager.process_received_message(
            message_id=message_id,
            receiver_system_id=SECONDARY_SYSTEM_ID
        )
        print(f"   ✗ {verify_msg}" if not is_valid else f"   ✓ {verify_msg}")
        
        # Mostrar reporte de seguridad
        print(f"\n4. Reporte de seguridad:")
        report = comm_manager.get_security_report()
        print(f"   - Intentos de alteración: {report['total_manipulation_attempts']}")
        if report['attempts']:
            for attempt in report['attempts']:
                print(f"     → Mensaje: {attempt['message_id'][:8]}..., Sistema: {attempt['system_id']}")


# ============================================================================
# DEMOSTRACIÓN DE ARQUITECTURA
# ============================================================================

def print_architecture_info():
    """Imprime información sobre la arquitectura del sistema."""
    print("\n\n" + "="*80)
    print("INFORMACIÓN ARQUITECTÓNICA")
    print("="*80)
    
    architecture = """
    SEPARACIÓN DE RESPONSABILIDADES:
    
    1. MÓDULO DE AUTENTICACIÓN (src/auth/)
       ├── user_entity.py          → Modelo de Usuario
       ├── user_repository.py      → Persistencia de usuarios
       ├── password_manager.py     → Seguridad de contraseñas (hash + salt)
       ├── two_factor_authenticator.py → TOTP/OTP
       └── authenticator.py        → Orquestador del flujo de autenticación
    
    2. MÓDULO DE COMUNICACIÓN (src/communication/)
       ├── message_entity.py       → Modelo de Mensaje
       ├── message_repository.py   → Persistencia de mensajes
       ├── integrity_verifier.py   → HMAC-SHA256 para verificación
       └── communication_manager.py → Orquestador de comunicación segura
    
    3. CONFIGURACIÓN CENTRALIZADA (src/config.py)
       - Políticas de seguridad
       - Algoritmos criptográficos
       - Parámetros de validez
    
    FLUJO DE AUTENTICACIÓN (2FA):
    ┌────────────────────────────────────────────────┐
    │ 1. Validar credenciales (usuario/contraseña)   │
    │    → PasswordManager.verify_password()         │
    ├────────────────────────────────────────────────┤
    │ 2. Generar desafío 2FA                         │
    │    → TwoFactorAuthenticator.generate_otp()    │
    ├────────────────────────────────────────────────┤
    │ 3. Verificar código 2FA                        │
    │    → TwoFactorAuthenticator.verify_otp_code()  │
    ├────────────────────────────────────────────────┤
    │ 4. Crear sesión autenticada                    │
    │    → AuthenticationManager.create_session()    │
    └────────────────────────────────────────────────┘
    
    FLUJO DE COMUNICACIÓN SEGURA:
    ┌────────────────────────────────────────────────┐
    │ 1. Enviar mensaje                              │
    │    → Generar HMAC-SHA256 del contenido         │
    │    → Guardar en repositorio                    │
    ├────────────────────────────────────────────────┤
    │ 2. Recibir mensaje                             │
    │    → Verificar integridad (HMAC)               │
    │    → Verificar expiración                      │
    │    → Procesar si válido                        │
    │    → Reportar si alterado (ALERTA)             │
    └────────────────────────────────────────────────┘
    
    DECISIONES ARQUITECTÓNICAS:
    
    ✓ Patrón Repository: Abstracción de persistencia
    ✓ Separación de Capas: Autenticación, Comunicación, Datos
    ✓ HMAC para integridad: Previene alteraciones y falsificaciones
    ✓ TOTP (RFC 6238): 2FA estándar sin dependencia del servidor
    ✓ SHA256 + Salt: Hash seguro resistente a Rainbow Tables
    ✓ Constant-time comparison: Previene timing attacks
    ✓ Bloqueo de cuenta: Protección contra fuerza bruta
    ✓ Auditoría completa: Registro de todos los eventos
    
    TRADE-OFFS ANALIZADOS:
    
    1. TOTP vs SMS/Email OTP:
       ✓ TOTP: Offline, más seguro, sin dependencia de terceros
       ✗ TOTP: Requiere autenticador instalado en el dispositivo
    
    2. HMAC vs Firmas Digitales:
       ✓ HMAC: Rápido, simple de implementar
       ✗ HMAC: Requiere compartir clave secreta
       → Usamos HMAC por simplicidad; en producción usar RSA/ECDSA
    
    3. Validez de mensajes:
       ✓ 1 hora: Balance entre usabilidad y seguridad
       ✗ Más corto: Problemas de sincronización
    
    """
    print(architecture)


# ============================================================================
# MAIN
# ============================================================================

def main():
    """Función principal."""
    setup_logging()
    logger = logging.getLogger(__name__)
    
    print("\n" + "█"*80)
    print("█" + " "*78 + "█")
    print("█" + "SISTEMA DE SEGURIDAD CON 2FA E INTEGRIDAD DE MENSAJES".center(78) + "█")
    print("█" + " "*78 + "█")
    print("█"*80)
    
    try:
        # Demostración de autenticación
        demo_authentication()
        
        # Demostración de integridad
        demo_message_integrity()
        
        # Información arquitectónica
        print_architecture_info()
        
        print("\n" + "="*80)
        print("EJECUCIÓN COMPLETADA EXITOSAMENTE")
        print("="*80)
        print("\nVerifique los logs en:")
        print(f"  - {LOG_FILE}")
        print(f"  - {AUDIT_LOG_FILE}")
        print("\nDatos persistidos en:")
        print(f"  - data/users.json")
        print(f"  - data/messages.json")
        
        logger.info("Ejecución completada exitosamente")
    
    except Exception as e:
        print(f"\n✗ Error durante ejecución: {e}")
        logger.error(f"Error durante ejecución: {e}", exc_info=True)
        return 1
    
    return 0


if __name__ == '__main__':
    sys.exit(main())
