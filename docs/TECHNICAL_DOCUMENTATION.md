# DOCUMENTACIÓN TÉCNICA
# Sistema de Autenticación 2FA e Integridad de Mensajes
# UPTC - Software II - Seguridad

---

## ÍNDICE
1. Arquitectura General
2. Módulo de Autenticación (2FA)
3. Módulo de Comunicación (Integridad)
4. Análisis de Decisiones Arquitectónicas
5. Trade-offs y Alternativas
6. Evidencias de Funcionamiento
7. Guía de Ejecución

---

## 1. ARQUITECTURA GENERAL

### 1.1 Visión General
El sistema está diseñado con **separación clara de responsabilidades**, implementando:
- **Módulo de Autenticación**: Gestión de usuarios y verificación de dos factores
- **Módulo de Comunicación**: Envío seguro de mensajes entre sistemas con verificación de integridad
- **Módulo de Configuración**: Centralización de parámetros de seguridad

```
┌─────────────────────────────────────────────────────────┐
│                    APLICACIÓN PRINCIPAL                 │
│                      (main.py)                          │
└───────────────┬─────────────────────────────┬───────────┘
                │                             │
        ┌───────▼─────────┐         ┌────────▼──────────┐
        │   AUTENTICACIÓN │         │  COMUNICACIÓN     │
        │   (src/auth/)   │         │  (src/comm/)      │
        └─────────────────┘         └───────────────────┘
                │                             │
        ┌───────▼──────────────┐     ┌──────▼────────────┐
        │ • Validación creds   │     │ • Envío mensajes  │
        │ • Generación 2FA     │     │ • Verificación    │
        │ • Sesiones           │     │   integridad      │
        │ • Hash de contraseñas│     │ • Rechazo alert.  │
        └─────────────────────┘     └───────────────────┘
                │                             │
        ┌───────▼──────────────┐     ┌──────▼────────────┐
        │  UserRepository      │     │ MessageRepository│
        │  PasswordManager     │     │ IntegrityVerifier│
        │  TwoFactorAuth       │     │                  │
        └─────────────────────┘     └───────────────────┘
                │                             │
        └───────┬──────────────────────────┬──┘
                │
        ┌───────▼──────────────┐
        │  Configuración Gral. │
        │    (config.py)       │
        └──────────────────────┘
```

### 1.2 Patrón de Diseño: Repository
Se implementa el patrón Repository para:
- Abstracción de la persistencia de datos
- Facilitar testing con mocks
- Independencia de la implementación de datos

```python
# Ejemplo: UserRepository abstrae los datos de usuarios
user_repo = UserRepository()
user = user_repo.find_by_username("usuario")  # Independiente del storage
```

---

## 2. MÓDULO DE AUTENTICACIÓN (2FA)

### 2.1 Flujo de Autenticación de Dos Pasos

```
┌─────────────────────────────────────────────────────────┐
│           FLUJO DE AUTENTICACIÓN 2FA                    │
└─────────────────────────────────────────────────────────┘

    ┌──────────────────┐
    │   Inicio Sesión  │
    │ (usuario/pass)   │
    └────────┬─────────┘
             │
    ┌────────▼──────────────────┐
    │ FASE 1: Validar           │
    │ Credenciales              │
    │                           │
    │ • Buscar usuario          │
    │ • Verificar contraseña    │
    │ • Verificar si está activo│
    │ • Verificar bloqueos      │
    └────────┬──────────────────┘
             │
      ┌──────▼───────┐
      │ Credenciales │
      │   VÁLIDAS    │
      └──────┬───────┘
             │
    ┌────────▼──────────────────┐
    │ FASE 2: Generar Desafío   │
    │ 2FA                       │
    │                           │
    │ • Iniciar desafío TOTP    │
    │ • Generar URI para QR     │
    │ • Enviar a usuario        │
    └────────┬──────────────────┘
             │
    ┌────────▼──────────────────┐
    │ FASE 3: Verificar Código  │
    │ 2FA                       │
    │                           │
    │ • Recibir código de user  │
    │ • Verificar TOTP          │
    │ • Validar intentos        │
    └────────┬──────────────────┘
             │
      ┌──────▼───────┐
      │ Código 2FA   │
      │   VÁLIDO     │
      └──────┬───────┘
             │
    ┌────────▼──────────────────┐
    │ FASE 4: Crear Sesión      │
    │                           │
    │ • Generar Session ID      │
    │ • Establecer expiración   │
    │ • Marcar 2FA verificado   │
    └────────┬──────────────────┘
             │
    ┌────────▼──────────────────┐
    │ ✓ Autenticación Exitosa   │
    │   Usuario Autenticado     │
    └───────────────────────────┘
```

### 2.2 Componentes del Módulo

**a) PasswordManager**
- Validación de fortaleza de contraseña
- Hash seguro con SHA256 + Salt aleatorio
- Verificación con comparación en tiempo constante

```python
# Política de seguridad de contraseña
PASSWORD_MIN_LENGTH = 8
PASSWORD_REQUIRE_UPPERCASE = True   # ✓ Requiere mayúscula
PASSWORD_REQUIRE_NUMBERS = True     # ✓ Requiere número
PASSWORD_REQUIRE_SPECIAL = True     # ✓ Requiere especial
PASSWORD_HASH_ALGORITHM = 'sha256'
```

**b) TwoFactorAuthenticator**
- Soporte para TOTP (RFC 6238)
- Generación de secretos Base32
- Verificación con ventana de tolerancia

```python
# Implementación de TOTP
import pyotp

secret = pyotp.random_base32()  # Generar secreto
totp = pyotp.TOTP(secret)       # Crear TOTP
code = totp.now()               # Código actual
is_valid = totp.verify(code)    # Verificar código
```

**c) AuthenticationManager**
- Orquesta el flujo completo de autenticación
- Gestión de sesiones
- Bloqueo por intentos fallidos

### 2.3 Seguridad de Contraseñas

**Generación de Hash:**
```
PASSWORD EN TEXTO PLANO: "MySecurePass123!"
                    ↓
        GENERAR SALT ALEATORIO (32 bytes)
                    ↓
        COMBINAR: salt + password
                    ↓
        APLICAR SHA256
                    ↓
ALMACENAR: "sha256$salt$hash"
```

**Ventajas:**
- Salt único por usuario previene Rainbow Tables
- SHA256 es computacionalmente seguro
- Comparación en tiempo constante previene timing attacks

### 2.4 TOTP (Time-based One-Time Password)

**Funcionamiento:**
```
SECRET: "2UQQ7ULD74XDUKX5CVML2YVHIE"  (almacenado en servidor y dispositivo)
                    ↓
        CADA 30 SEGUNDOS
                    ↓
    GENERAR CÓDIGO DE 6 DÍGITOS
        (basado en tiempo y secreto)
                    ↓
    USUARIO ESCANEA CON AUTENTICADOR
        (Google Authenticator, Authy, etc.)
                    ↓
    USUARIO VE CÓDIGO Y LO INGRESA
                    ↓
    SERVIDOR VERIFICA CÓDIGO
        (con ventana de tolerancia ±30s)
```

**Ventajas TOTP:**
- No requiere conexión a internet
- Sincronización basada en tiempo del dispositivo
- Estándar RFC 6238
- No depende de terceros (SMS/Email)

---

## 3. MÓDULO DE COMUNICACIÓN (INTEGRIDAD)

### 3.1 Flujo de Comunicación Segura

```
┌──────────────────────────────────────────────────────┐
│   COMUNICACIÓN INTER-SISTEMAS CON INTEGRIDAD         │
└──────────────────────────────────────────────────────┘

SISTEMA PRIMARIO              CANAL INSEGURO            SISTEMA SECUNDARIO
     │                              │                            │
     │  1. Crear Mensaje            │                            │
     ├─────────────────────────────►│                            │
     │                              │  2. Calcular HMAC-SHA256   │
     │                              │  ├──────────────────────►  │
     │                              │                      Mensaje + Hash
     │                              │                            │
     │                              │  3. Recibir & Verificar   │
     │                              │  │   ├─ Recalcular HMAC    │
     │                          ┌───┼──┘   ├─ Comparar Hashes    │
     │                    ¿ALTERADO?      ├─ Verificar expiración│
     │                          │         └─ Aceptar si válido   │
     │                      SÍ  │ NO                            │
     │                          │  │                            │
     │                    ALERTA │  ✓ Procesar               ✓ OK
     │                   CRÍTICA │  │
     │                          │  ├──────────────────────►|
     │                          │  │       Procesar
     │                          │  │
```

### 3.2 Verificación de Integridad: HMAC-SHA256

**Proceso:**
```
CONTENIDO: "Transferencia de 50000 USD"
TIMESTAMP: "2024-01-15T10:30:45.123456"
CLAVE_SECRETA: "secret-key-compartida"

DATOS_A_FIRMAR = contenido + "|" + timestamp
                    ↓
HMAC-SHA256(DATOS_A_FIRMAR, CLAVE_SECRETA)
                    ↓
HASH_GENERADO = "a3f2e9c1b6d4...e8f7"  (64 caracteres hexadecimales)

ENVIAR: {
    "contenido": "Transferencia de 50000 USD",
    "timestamp": "2024-01-15T10:30:45.123456",
    "message_hash": "a3f2e9c1b6d4...e8f7"
}
```

**Verificación en Receptor:**
```
RECIBIR: {contenido, timestamp, message_hash}
                    ↓
RECALCULAR: HMAC-SHA256(contenido + timestamp, CLAVE_SECRETA)
                    ↓
COMPARAR: hash_recibido vs hash_calculado
                    ↓
        ¿IGUALES? 
        SÍ: ✓ Mensaje íntegro
        NO: ✗ ALERTA - Mensaje alterado
```

**Ventajas de HMAC:**
- Detecta alteraciones en el contenido
- Previene falsificación (solo servidor tiene clave)
- Rápido y eficiente
- Estándar de la industria (RFC 2104)

### 3.3 Detección de Ataques

**Caso 1: Mensaje alterado**
```
ORIGINAL:
"Autorización: acceso nivel 3"
Hash: 9f2e8c1d...

ALTERADO POR ATACANTE:
"Autorización: acceso nivel 100 (root)"
Hash: 9f2e8c1d... (sin cambiar)

VERIFICACIÓN:
✗ FALLO - El hash no coincide
✗ ALERTA DE SEGURIDAD
✗ Mensaje rechazado
```

**Caso 2: Inyección de timestamp falso**
```
MENSAJE VIEJOO:
"Timestamp: 2023-01-01T00:00:00"

VERIFICACIÓN DE EXPIRACIÓN:
tiempo_actual - timestamp > 3600 segundos
✗ EXPIRADO - Mensaje rechazado
```

### 3.4 Componentes del Módulo

**a) IntegrityVerifier**
- Cálculo de HMAC-SHA256
- Verificación de integridad
- Control de expiración de mensajes

**b) MessageRepository**
- Persistencia de mensajes
- Auditoría de intentos de manipulación
- Recuperación por filtros

**c) CommunicationManager**
- Orquesta el envío y recepción segura
- Genera reportes de seguridad
- Logging de intentos maliciosos

---

## 4. ANÁLISIS DE DECISIONES ARQUITECTÓNICAS

### 4.1 Decisión 1: Patrón Repository

**Elección:** Repository pattern

**Justificación:**
- ✓ Abstracción de la persistencia
- ✓ Facilita testing con mocks
- ✓ Cambio fácil del storage (JSON → BD)
- ✓ Lógica de negocio independiente de datos

**Alternativas consideradas:**
- ✗ Direct database access: Acoplamiento, difícil de testear
- ✗ ORM (SQLAlchemy): Overhead para proyecto educativo

---

### 4.2 Decisión 2: Método de 2FA

**Elección:** TOTP (RFC 6238)

**Justificación:**
- ✓ Offline - No depende de conectividad
- ✓ Estándar internacional (RFC 6238)
- ✓ Compatible con autenticadores populares
- ✓ Más seguro que SMS/Email
- ✓ Sin costo de terceros

**Trade-off:**
```
┌────────────────┬──────────────────┬──────────────────┐
│              │ TOTP             │ SMS OTP          │
├────────────────┼──────────────────┼──────────────────┤
│ Offline       │ ✓ Sí             │ ✗ No             │
│ Costo         │ ✓ Gratis         │ ✗ $$ por SMS     │
│ Privacidad    │ ✓ Sin terceros   │ ✗ Proveedor SMS  │
│ Seguridad     │ ✓ Alta           │ ✗ Intercepción   │
│ Usabilidad    │ ✗ Requiere app   │ ✓ Fácil (SMS)    │
│ Instalación   │ ✗ Usuario conf.  │ ✓ Automática     │
└────────────────┴──────────────────┴──────────────────┘

DECISIÓN: TOTP es superior por seguridad
```

---

### 4.3 Decisión 3: Hash de Integridad

**Elección:** HMAC-SHA256

**Justificación:**
- ✓ Rápido y eficiente
- ✓ Estándar RFC 2104
- ✓ Previene falsificación con clave secreta
- ✓ Simple de implementar

**Alternativas consideradas:**
```
┌────────────────┬──────────────┬────────────┬──────────────┐
│              │ HMAC-SHA256  │ RSA Sign   │ ECDSA Sign   │
├────────────────┼──────────────┼────────────┼──────────────┤
│ Velocidad     │ ✓✓ Muy rápido│ ✗ Lento   │ ✓ Rápido     │
│ Complejidad   │ ✓✓ Simple    │ ✗ Compleja│ ✗ Compleja   │
│ Clave         │ Simétrica    │ Asimétrica│ Asimétrica   │
│ Repudio       │ ✗ Simétrica  │ ✓ Asim.   │ ✓ Asim.      │
│ Implementación│ ✓ Builtin    │ ✓ Builtin │ ✓ Builtin    │
└────────────────┴──────────────┴────────────┴──────────────┘

DECISIÓN: HMAC por simplicidad (proyecto educativo)
          En producción → RSA/ECDSA para no-repudio
```

---

### 4.4 Decisión 4: Almacenamiento Temporario

**Elección:** JSON files (educativo) + sesiones en memoria

**Justificación:**
- ✓ Simplicidad para aprendizaje
- ✓ No requiere base de datos
- ✓ Fácil de inspeccionar

**Escalabilidad:**
```
DESARROLLO        PRODUCCIÓN
┌─────────────┐   ┌──────────────────┐
│  JSON files │ → │  PostgreSQL/MySQL│
│  En memoria │ → │  Redis (sesiones)│
└─────────────┘   └──────────────────┘
```

---

## 5. TRADE-OFFS Y ANÁLISIS

### 5.1 Seguridad vs Usabilidad

```
SEGURIDAD ALTA
     ↑
     │  TOTP + Bloqueo cuenta + Hash
     │         (Sistema implementado)
     │
     │  PASSWORD + 2FA email
     │
     │  PASSWORD + Bloqueo
     │
     └──────────────────────┬──────────────► USABILIDAD
              Baja               Alta

TRADE-OFF ELEGIDO:
- TOTP requiere setup inicial (Authenticator)
- Pero ofrece máxima seguridad después
```

### 5.2 Performance vs Seguridad

```
VERIFIER PASSWORD:
┌──────────────────┬──────────────┬────────────┐
│ Algoritmo        │ Velocidad    │ Seguridad  │
├──────────────────┼──────────────┼────────────┤
│ MD5              │ Muy rápido   │ ✗ Débil    │
│ SHA1             │ Rápido       │ ✗ Débil    │
│ SHA256           │ Rápido       │ ✓ Bueno    │
│ bcrypt (recom.)  │ Lento (by    │ ✓✓ Mejor  │
│ scrypt           │ Muy lento    │ ✓✓ Mejor  │
└──────────────────┴──────────────┴────────────┘

TRADE-OFF ELEGIDO: SHA256
- Educativo (fácil entender)
- En producción: bcrypt/scrypt con cost factor ajustable
```

### 5.3 Escalabilidad vs Simplicidad

```
COMPLEJIDAD ARQUITECTÓNICA

        ALTA
         ↑
         │  Microservicios
         │  │ Caché distribuido
         │  │ │ Load balancer
         │  │ │ │ BD replicada
         │  │ │ │ │
    ┌────┴─┴─┴─┴─┴─────────
    │                       
    │  Monolito modular (implementado)
    │  │ Single app, modular
    │  │ Base de datos local
    │  │ Sessions en memoria
    │  │
    └─┴─────────────────────► BAJA
    
DECISIÓN: Monolito modular para proyecto educativo
         Escalable añadiendo módulos sin romper
```

---

## 6. EVIDENCIAS DE FUNCIONAMIENTO

### 6.1 Tests Unitarios

El sistema incluye tests completos para:

**Tests de Autenticación:**
- ✓ Generación de secreto TOTP
- ✓ Verificación de códigos TOTP válidos e inválidos
- ✓ Registro de usuarios
- ✓ Validación de credenciales
- ✓ Creación de sesiones
- ✓ Expiración de sesiones

**Tests de Integridad:**
- ✓ Cálculo de HMAC-SHA256
- ✓ Verificación de mensajes íntegros
- ✓ Detección de mensajes alterados
- ✓ Detección de intentos de manipulación
- ✓ Reportes de seguridad

**Tests de Contraseñas:**
- ✓ Validación de fortaleza
- ✓ Hash y verificación
- ✓ Generación de contraseñas aleatorias

### 6.2 Escenar OS de Prueba

**Escenario 1: Autenticación Exitosa**
```
Entrada: usuario="alice", password="SecurePass123!", 2FA=correcto
Resultado: ✓ Sesión creada
Verificación: Session está en sesiones activas
```

**Escenario 2: 2FA Incorrecta**
```
Entrada: usuario="alice", password=correcta, 2FA="000000"
Resultado: ✗ Acceso denegado
Verificación: No se crea sesión
```

**Escenario 3: Mensaje Íntegro**
```
Entrada: Mensaje creado, integridad verificada
Resultado: ✓ Mensaje aceptado, procesado
Verificación: is_verified=true
```

**Escenario 4: Mensaje Alterado**
```
Entrada: Mensaje original, contenido alterado
Resultado: ✗ ALERTA DE SEGURIDAD
Verificación: Mensaje rechazado, intento registrado
```

---

## 7. GUÍA DE EJECUCIÓN

### 7.1 Instalación

```bash
# 1. Crear entorno virtual
python -m venv venv

# 2. Activar entorno
source venv/bin/activate  # Linux/Mac
# o
venv\Scripts\activate     # Windows

# 3. Instalar dependencias
pip install -r requirements.txt

# 4. Crear directorios necesarios
mkdir -p data logs
```

### 7.2 Ejecutar Demostración

```bash
# Desde la raíz del proyecto
python src/main.py
```

**Salida esperada:**
```
════════════════════════════════════════════════════════
SISTEMA DE SEGURIDAD CON 2FA E INTEGRIDAD DE MENSAJES
════════════════════════════════════════════════════════

[ESCENARIO 1] Credenciales y 2FA correctos → Acceso permitido
✓ Usuario 'usuario_valido' registrado exitosamente
✓ Credenciales correctas. Completar verificación 2FA
✓ Escanee el código QR con su autenticador
✓ Código TOTP válido - Autenticación completada
✓ Sesión creada

[ESCENARIO 2] Credenciales incorrectas → Acceso denegado
✗ Usuario o contraseña incorrectos

[ESCENARIO 1] Mensaje íntegro → Aceptado
✓ Mensaje enviado exitosamente
✓ Integridad del mensaje verificada
✓ Mensaje íntegro y aceptado

[ESCENARIO 2] Mensaje alterado → Rechazado
✗ ¡ALERTA: El mensaje fue alterado! No se procesa.
```

### 7.3 Ejecutar Tests

```bash
# Todos los tests
python -m unittest discover tests

# Tests específicos
python -m unittest tests.test_auth
python -m unittest tests.test_communication
python -m unittest tests.test_password
```

### 7.4 Archivos Generados

```
Seguridad/
├── data/
│   ├── users.json          # Usuarios registrados
│   ├── messages.json       # Mensajes enviados
│   └── sessions.json       # Sesiones activas
└── logs/
    ├── system.log          # Log de aplicación
    └── audit.log           # Log de auditoría
```

---

## 8. VULNERABILIDADES PREVENIDAS

| Vulnerabilidad | Prevención |
|---|---|
| Fuerza bruta | Bloqueo de cuenta tras 5 intentos |
| Rainbow Tables | Salt único por contraseña (SHA256 + salt) |
| Timing attacks | Comparación en tiempo constante |
| Replay attacks | HMAC con timestamp incluido |
| Alteración de mensajes | HMAC-SHA256 + verificación integridad |
| Inyección de mensajes | Verificación de sistema receptor |
| Expiración de sesiones | Timestamp y validación periódica |
| SQL Injection | No se usa SQL (JSON files) |

---

## 9. CONCLUSIONES

Este sistema demuestra:

1. **Separación correcta de responsabilidades** mediante patrones de diseño
2. **Implementación segura de autenticación 2FA** con TOTP estándar
3. **Verificación de integridad** con HMAC-SHA256
4. **Análisis consciente de trade-offs** entre seguridad y usabilidad
5. **Protección contra ataques específicos** (fuerza bruta, alteración, replay)
6. **Arquitectura modular y escalable** para sistemas de producción

El código puede extenderse para añadir:
- Base de datos persistente (PostgreSQL)
- Cache distribuido (Redis)
- Auditoría centralizada (ELK Stack)
- Microservicios (Docker/Kubernetes)

---

**Fecha:** Enero 2024  
**Curso:** Software II - Seguridad (UPTC)  
**Semestre:** 8º
