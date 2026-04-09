# Sistema de Seguridad con Autenticación 2FA e Integridad de Mensajes

**UPTC - Software II - Seguridad - Semestre 8**

---

## 📋 Descripción General

Sistema integral que implementa:

1. **Autenticación de Dos Pasos (2FA)** con TOTP (RFC 6238)
2. **Verificación de Integridad de Mensajes** con HMAC-SHA256
3. **Separación de responsabilidades** mediante patrón Repository
4. **Análisis completo de decisiones arquitectónicas** y trade-offs

El sistema demuestra:
- ✓ Autenticación segura con soporte para 2FA
- ✓ Prevención de manipulación de mensajes
- ✓ Detección de ataques (fuerza bruta, alteración, replay)
- ✓ Registro de auditoría completo
- ✓ Escalabilidad modular

---

## 🏗️ Arquitectura

### Estructura de Directorios

```
Seguridad/
├── src/
│   ├── __init__.py
│   ├── config.py                # Configuración centralizada
│   ├── main.py                  # Aplicación principal y demo
│   │
│   ├── auth/                    # MÓDULO DE AUTENTICACIÓN
│   │   ├── __init__.py
│   │   ├── authenticator.py     # Orquestador 2FA
│   │   ├── two_factor_authenticator.py  # TOTP/OTP
│   │   ├── password_manager.py  # Hash + validación
│   │   ├── user_entity.py       # Modelo Usuario
│   │   └── user_repository.py   # Persistencia Usuarios
│   │
│   └── communication/           # MÓDULO DE COMUNICACIÓN
│       ├── __init__.py
│       ├── communication_manager.py  # Orquestador seguro
│       ├── integrity_verifier.py     # HMAC-SHA256
│       ├── message_entity.py    # Modelo Mensaje
│       └── message_repository.py # Persistencia Mensajes
│
├── tests/                       # TESTS UNITARIOS
│   ├── test_auth.py             # Tests autenticación
│   ├── test_communication.py    # Tests comunicación
│   └── test_password.py         # Tests contraseñas
│
├── docs/
│   └── TECHNICAL_DOCUMENTATION.md  # Documentación técnica detallada
│
├── data/                        # Persiste datos (JSON)
├── logs/                        # Logs de aplicación y auditoría
│
├── README.md                    # Este archivo
├── requirements.txt             # Dependencias Python
├── .gitignore                   # Archivos a ignorar en Git
└── LICENSE
```

### Componentes Principales

```
┌─────────────────────────────────────────┐
│       AuthenticationManager             │
│  - Validar credenciales (fase 1)       │
│  - Generar desafío 2FA (fase 2)        │
│  - Verificar código 2FA (fase 3)       │
│  - Crear/validar sesiones (fase 4)     │
└─────────────────────────────────────────┘

┌─────────────────────────────────────────┐
│       CommunicationManager              │
│  - Enviar mensaje + generar HMAC       │
│  - Recibir + verificar integridad      │
│  - Detectar alteraciones               │
│  - Generar reportes seguridad          │
└─────────────────────────────────────────┘
```

---

## 🔐 Características de Seguridad

### 1. Autenticación 2FA

**Método:** TOTP (Time-based One-Time Password)

```
Paso 1: Usuario/Contraseña
├─ Hash SHA256 + Salt
└─ Bloqueo tras 5 intentos

Paso 2: Generar Desafío
├─ URI QR (Google Authenticator, Authy, FreeOTP)
└─ Scanner en dispositivo del usuario

Paso 3: Verificar Código
├─ Validación de código TOTP
├─ Maxon 3 intentos fallidos/5 minutos
└─ Prevención de fuerza bruta

Paso 4: Sesión
├─ Session ID único
├─ Expiración 8 horas
└─ Marca 2FA verificado
```

**Ventajas TOTP:**
- ✓ Offline (no requiere internet)
- ✓ Estándar RFC 6238
- ✓ Más seguro que SMS
- ✓ Compatible con autenticadores populares

### 2. Verificación de Integridad

**Método:** HMAC-SHA256

```
ENVÍO:
┌─ Contenido: "Transferencia 50000"
├─ Timestamp: "2024-01-15T10:30:45Z"
└─ HMAC-SHA256(contenido + timestamp) = "a3f2e9c..."

RECEPCIÓN:
┌─ Recalcular HMAC con misma fórmula
┌─ Comparar con HMAC recibido
└─ ¿IGUAL? → Íntegro ✓ | ¿DIFERENTE? → ¡ALTERADO! ✗
```

**Protecciones:**
- ✓ Detecta alteración de contenido
- ✓ Previene falsificación (clave secreta compartida)
- ✓ Verifica expiración (1 hora por defecto)
- ✓ Rechazo automático si intégridad falla

### 3. Prevención de Ataques

| Ataque | Prevención |
|--------|-----------|
| **Fuerza Bruta** | Bloqueo cuenta tras 5 fallos |
| **Rainbow Tables** | Salt único (32 bytes) por contraseña |
| **Timing Attacks** | Comparación constante-time |
| **Replay Attacks** | HMAC include timestamp + validación |
| **Man-in-the-Middle** | HMAC detecta alteraciones |
| **Alteración Mensajes** | Verificación integridad en recepción |

---

## ⚙️ Instalación

### Requisitos

- Python 3.8+
- pip (gestor de paquetes)

### Pasos

```bash
# 1. Crear entorno virtual
python -m venv venv

# 2. Activar entorno
# En Linux/Mac:
source venv/bin/activate

# En Windows:
venv\Scripts\activate

# 3. Instalar dependencias
pip install -r requirements.txt

# 4. Crear directorios necesarios
mkdir -p data logs
```

---

## 🚀 Uso

### Ejecutar Demostración Completa

```bash
python src/main.py
```

**Salida:** 
- Demostración 1: Todos los escenarios de autenticación 2FA
- Demostración 2: Todos los escenarios de integridad de mensajes
- Reporte arquitectónico

**Archivos generados:**
- `data/users.json` - Usuarios registrados
- `data/messages.json` - Mensajes enviados
- `logs/system.log` - Log de aplicación
- `logs/audit.log` - Log de auditoría


## 🌐 Interfaz Web

### Ejecutar Aplicación Web

```bash
# Asegurarse de que las dependencias estén instaladas
pip install -r requirements.txt

# Ejecutar la aplicación web
python src/web_app.py
```

**Acceder:** Abrir navegador en `http://localhost:5000`

### Funcionalidades Web

- **🏠 Página Principal:** Información del sistema y navegación
- **📝 Registro:** Crear cuenta con validación de contraseña y opción 2FA
- **🔑 Login:** Autenticación con usuario/contraseña + 2FA si está habilitado
- **📊 Dashboard:** Panel de control con estado de cuenta y mensajes
- **📨 Enviar Mensajes:** Interfaz para enviar mensajes con integridad HMAC-SHA256
- **📬 Recibir Mensajes:** Verificar y procesar mensajes entrantes
- **🚪 Logout:** Cerrar sesión de forma segura

### Flujo de Uso Web

1. **Registro:** Crear cuenta con o sin 2FA
2. **Login:** Ingresar credenciales
3. **2FA:** Si habilitado, escanear QR y verificar código
4. **Dashboard:** Ver estado y enviar/recibir mensajes
5. **Mensajes:** Enviar mensajes seguros y verificar integridad de los recibidos

---

## 🧪 Ejecutar Tests

```bash
# Todos los tests
python -m unittest discover tests -v

# Tests específicos
python -m unittest tests.test_auth -v
python -m unittest tests.test_communication -v
python -m unittest tests.test_password -v

# Un test específico
python -m unittest tests.test_auth.TestAuthenticationManager.test_register_user_success -v
```

**Cobertura esperada:**
- ✓ Autenticación: >90%
- ✓ Comunicación: >90%
- ✓ Contraseñas: 100%

---

## 📊 Escenarios de Prueba

### Escenario 1: Autenticación Exitosa
```
Entrada:
- usuario: "usuario_valido"
- contraseña: "SecurePass123!"
- 2FA: código TOTP válido

Resultado: ✓ Sesión creada

Verificación:
- Usuario encontrado en repositorio
- Contraseña verificada con hash
- Código TOTP validado
- Session ID generado y almacenado
```

### Escenario 2: Credenciales Incorrectas
```
Entrada:
- usuario: "usuario_valido"
- contraseña: "WrongPassword"

Resultado: ✗ Acceso denegado

Verificación:
- Contraseña no coincide con hash
- Contador intentos fallidos incrementado
- No se facilita desafío 2FA
```

### Escenario 3: 2FA Incorrecto
```
Entrada:
- Credenciales correctas
- Código 2FA: "000000" (incorrecto)

Resultado: ✗ Acceso denegado

Verificación:
- Código no coincide con TOTP válido
- Intentos fallidos incrementados
- Tras 3 fallos: bloqueo de 5 minutos
```

### Escenario 4: Mensaje Íntegro
```
Entrada:
- Contenido enviado: "Información confidencial"
- HMAC calculado: "a3f2e9c..."
- HMAC recibido: "a3f2e9c..." (idéntico)

Resultado: ✓ Mensaje aceptado

Verificación:
- Hash válido
- Timestamp dentro de validez (< 1 hora)
- Mensaje procesado
- Marcado como verificado
```

### Escenario 5: Mensaje Alterado
```
Entrada:
- Contenido ORIGINAL: "Autorización: nivel 3"
- Contenido ALTERADO: "Autorización: nivel 100"
- HMAC original: "...1a2b"
- HMAC recalculado: "...9z8y" (diferente)

Resultado: ✗ ¡ALERTA DE SEGURIDAD! Mensaje rechazado

Verificación:
- Hash no coincide con recalculado
- Intento de alteración registrado
- Mensaje rechazado sin procesar
- Reporte de seguridad generado
```


## ✨ Características Implementadas

- [x] Autenticación con usuario/contraseña
- [x] Segundo factor TOTP (RFC 6238)
- [x] Contraseñas seguras (SHA256 + Salt)
- [x] Detección de fuerza bruta
- [x] Verificación de integridad HMAC-SHA256
- [x] Detección de mensajes alterados
- [x] Registro de auditoría
- [x] Gestión de sesiones
- [x] Tests unitarios completos
- [x] Documentación técnica
- [x] Análisis de trade-offs

---

## 🎯 Objetivos Alcanzados

✓ **Requisitos Funcionales:**
- Módulo de autenticación con 2FA
- Módulo de comunicación con integridad
- Validación en ambos factores
- Rechazo de mensajes alterados

✓ **Requisitos Arquitectónicos:**
- Separación clara entre módulos
- Patrón Repository para persistencia
- Configuración centralizada
- Logging y auditoría

✓ **Requisitos de Seguridad:**
- TOTP para 2FA seguro
- HMAC-SHA256 para integridad
- Hash + Salt para contraseñas
- Protección contra ataques comunes


