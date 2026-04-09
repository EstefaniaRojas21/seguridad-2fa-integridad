"""
Script simple para diagnosticar el problema de login
"""

import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from src.auth.authenticator import AuthenticationManager

print("=" * 80)
print("DIAGNÓSTICO RÁPIDO DE LOGIN")
print("=" * 80)

auth = AuthenticationManager()

# Obtener usuarios
users = auth.user_repo.get_all_users()
print(f"\n👥 Total de usuarios en el sistema: {len(users)}")

for user in users:
    print(f"\n{'='*80}")
    print(f"Usuario: {user.username}")
    print(f"Email: {user.email}")
    print(f"Activo: {'✓ Sí' if user.is_active else '✗ No'}")
    print(f"2FA: {'✓ Habilitado' if user.two_fa_enabled else '✗ Deshabilitado'}")
    
    # Probar 5 contraseñas comunes
    test_passwords = [
        'test123',
        'SecurePass123!',
        'password',
        '123456',
        'Estefania'
    ]
    
    print(f"\nProbando contraseñas comunes para {user.username}:")
    found_valid = False
    for test_pass in test_passwords:
        valid = auth.password_manager.verify_password(test_pass, user.password_hash)
        status = "✓ VÁLIDA" if valid else "✗ Inválida"
        print(f"  {test_pass:20} {status}")
        if valid:
            found_valid = True
    
    if not found_valid:
        print("\n⚠️  Ninguna contraseña común funciona")
        print("Tries with validate_credentials:")
        for test_pass in test_passwords:
            valid, msg, _ = auth.validate_credentials(user.username, test_pass)
            if valid:
                print(f"  ✓ {test_pass}: {msg}")
                break

print("\n" + "=" * 80)
print("FIN DEL DIAGNÓSTICO")
print("=" * 80)
