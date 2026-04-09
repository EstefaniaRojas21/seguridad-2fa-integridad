"""
Configuración centralizada del sistema de autenticación y comunicación segura.
Define constantes, parámetros de seguridad y configuración global.
"""

import os
from datetime import timedelta

# ============================================================================
# CONFIGURACIÓN DE SEGURIDAD - 2FA
# ============================================================================
TWO_FA_ENABLE = True
TWO_FA_TIMEOUT = 300  # 5 minutos en segundos
TWO_FA_MAX_ATTEMPTS = 3
TWO_FA_CODE_LENGTH = 6

# Método de 2FA: 'totp', 'email_otp', 'sms_otp'
TWO_FA_METHOD = 'totp'

# ============================================================================
# CONFIGURACIÓN DE AUTENTICACIÓN
# ============================================================================
PASSWORD_MIN_LENGTH = 8
PASSWORD_REQUIRE_UPPERCASE = True
PASSWORD_REQUIRE_NUMBERS = True
PASSWORD_REQUIRE_SPECIAL = True
PASSWORD_HASH_ALGORITHM = 'sha256'

# ============================================================================
# CONFIGURACIÓN DE INTEGRIDAD DE MENSAJES
# ============================================================================
MESSAGE_HASH_ALGORITHM = 'sha256'  # Algoritmo para generar hashes
MESSAGE_SIGNATURE_ENABLED = True
MESSAGE_EXPIRY_TIME = 3600  # 1 hora en segundos
ENABLE_MESSAGE_ENCRYPTION = True  # Cifrado adicional de mensajes

# ============================================================================
# CONFIGURACIÓN DE BASE DE DATOS (simulada)
# ============================================================================
USERS_STORAGE_FILE = 'data/users.json'
MESSAGES_STORAGE_FILE = 'data/messages.json'
SESSIONS_STORAGE_FILE = 'data/sessions.json'

# ============================================================================
# CONFIGURACIÓN DE SISTEMAS
# ============================================================================
PRIMARY_SYSTEM_NAME = "Sistema Principal"
SECONDARY_SYSTEM_NAME = "Sistema Secundario"
PRIMARY_SYSTEM_ID = "PRIMARY_001"
SECONDARY_SYSTEM_ID = "SECONDARY_001"

# ============================================================================
# CONFIGURACIÓN DE LOGGING
# ============================================================================
LOG_LEVEL = 'INFO'
LOG_FILE = 'logs/system.log'
ENABLE_AUDIT_LOG = True
AUDIT_LOG_FILE = 'logs/audit.log'

# ============================================================================
# CONFIGURACIÓN DE COMUNICACIÓN
# ============================================================================
MESSAGE_QUEUE_MAX_SIZE = 1000
MESSAGE_RETRY_ATTEMPTS = 3
MESSAGE_RETRY_DELAY = 5  # segundos

# ============================================================================
# CLAVES SECRETAS (en producción usar variables de entorno)
# ============================================================================
SECRET_KEY = os.getenv('SECRET_KEY', 'dev-secret-key-change-in-production')
ENCRYPTION_KEY = os.getenv('ENCRYPTION_KEY', 'dev-encryption-key-do-not-use')

# ============================================================================
# CONFIGURACIÓN DE ENTORNO
# ============================================================================
ENVIRONMENT = os.getenv('ENVIRONMENT', 'development')  # development, production
DEBUG = ENVIRONMENT == 'development'
