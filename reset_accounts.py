"""
Script para resetear usuarios bloqueados y crear nueva cuenta de prueba
"""

import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from src.auth.authenticator import AuthenticationManager
from datetime import datetime

print("=" * 80)
print("HERRAMIENTA DE RESETEO DE CUENTAS")
print("=" * 80)

auth = AuthenticationManager()

# Obtener usuarios actuales
users = auth.user_repo.get_all_users()

print(f"\n📋 Usuarios actuales ({len(users)}):")
print("-" * 80)
for user in users:
    status = "🟢 ACTIVO" if user.is_active else "🔴 INACTIVO"
    blocked = " (BLOQUEADO)" if user.locked_until and datetime.now() < user.locked_until else ""
    print(f"  {user.username:20} {status}{blocked}")

# Limpiar data
print("\n🧹 Limpiando cuentas bloqueadas y data vieja...")
cleaned = 0
new_users = []

for user in users:
    # Mantener solo Estefania que es el usuario original
    if user.username == "Estefania":
        # Desbloquear si está bloqueado
        user.locked_until = None
        user.failed_login_attempts = 0
        new_users.append(user)
        print(f"  ✓ {user.username} - Desbloqueado y limpiado")
        cleaned += 1

# Guardar usuarios limpios
for user in new_users:
    auth.user_repo.save(user)

print(f"\n✓ {cleaned} cuenta(s) limpiada(s)")

# Crear usuario de prueba
print("\n" + "=" * 80)
print("CREAR NUEVA CUENTA DE PRUEBA")
print("=" * 80)

username = "demo"
email = "demo@example.com"
password = "Demo123!@#"
enable_2fa = False

print(f"\nCreando cuenta de prueba:")
print(f"  Usuario: {username}")
print(f"  Email: {email}")
print(f"  Contraseña: {password}")
print(f"  2FA: {'Habilitado' if enable_2fa else 'Deshabilitado'}")

success, msg = auth.register_user(username, email, password, enable_2fa)

if success:
    print(f"\n✓ {msg}")
    print("\n🎯 Ahora puedes probar con:")
    print(f"   Usuario: {username}")
    print(f"   Contraseña: {password}")
else:
    print(f"\n✗ Error: {msg}")

print("\n" + "=" * 80)
print("IMPORTANTES:")
print("=" * 80)
print("""
1. Los usuarios bloqueados han sido desbloqueados
2. Se creó la cuenta 'demo' con contraseña 'Demo123!@#'
3. Prueba ahora con http://localhost:5000

Si sigue sin funcionar:
- Asegúrate de escribir EXACTAMENTE el usuario y contraseña
- Incluir mayúsculas, minúsculas, números y símbolos (!)
- Esperar 15 minutos si la cuenta se bloquea de nuevo

Para ver el panel de debug:
http://localhost:5000/debug
""")

print("\n" + "=" * 80)
