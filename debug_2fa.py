"""
Herramienta de debugging de 2FA
Permite verificar y resolver problemas con la autenticación 2FA
"""

import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from src.auth.authenticator import AuthenticationManager
import pyotp

print("=" * 80)
print("🔍 HERRAMIENTA DE DEBUG - 2FA")
print("=" * 80)

auth = AuthenticationManager()

# Menu
while True:
    print("\n" + "=" * 80)
    print("OPCIONES:")
    print("=" * 80)
    print("1. Verificar status de 2FA para un usuario")
    print("2. Generar código TOTP para un usuario")
    print("3. Probar flujo completo de 2FA")
    print("4. Resetear 2FA de un usuario (deshabilitar)")
    print("5. Salir")
    print("-" * 80)
    
    opcion = input("\nElige una opción (1-5): ").strip()
    
    if opcion == "5":
        print("¡Adiós!")
        break
    
    elif opcion == "1":
        print("\nOPCIÓN 1: Verificar status de 2FA")
        print("-" * 80)
        usernames = [u.username for u in auth.user_repo.get_all_users()]
        print(f"Usuarios disponibles: {', '.join(usernames)}")
        username = input("Ingresa usuario a verificar: ").strip()
        
        user = auth.user_repo.find_by_username(username)
        if not user:
            print(f"❌ Usuario '{username}' no encontrado")
            continue
        
        print(f"\n✓ Usuario: {user.username}")
        print(f"  Email: {user.email}")
        print(f" 2FA: {'✓ HABILITADO' if user.two_fa_enabled else '✗ DESHABILITADO'}")
        if user.two_fa_secret:
            print(f"  Secreto 2FA: {user.two_fa_secret[:10]}...")
        print(f"  Bloqueado: {'✓ SÍ' if user.locked_until else '✗ NO'}")
    
    elif opcion == "2":
        print("\nOPCIÓN 2: Generar código TOTP")
        print("-" * 80)
        username = input("Ingresa usuario: ").strip()
        
        user = auth.user_repo.find_by_username(username)
        if not user:
            print(f"❌ Usuario '{username}' no encontrado")
            continue
        
        if not user.two_fa_secret:
            print(f"❌ Usuario no tiene 2FA habilitado")
            continue
        
        try:
            totp = pyotp.TOTP(user.two_fa_secret)
            code = totp.now()
            print(f"\n✓ Código TOTP actual: {code}")
            print(f"  (Válido por ~30 segundos)")
            
            import time
            time_remaining = 30 - (int(time.time()) % 30)
            print(f"  Expira en: {time_remaining} segundos")
        except Exception as e:
            print(f"❌ Error: {e}")
    
    elif opcion == "3":
        print("\nOPCIÓN 3: Probar flujo completo de 2FA")
        print("-" * 80)
        username = input("Ingresa usuario: ").strip()
        password = input("Ingresa contraseña: ").strip()
        
        # Validar credenciales
        valid, msg, user_id = auth.validate_credentials(username, password)
        if not valid:
            print(f"❌ Credenciales inválidas: {msg}")
            continue
        
        print(f"✓ Credenciales correctas")
        
        # Iniciar desafío
        success, challenge_msg, qr_uri = auth.initiate_2fa_challenge(user_id)
        if not success:
            print(f"❌ Error en desafío: {challenge_msg}")
            continue
        
        print(f"✓ Desafío 2FA iniciado")
        
        # Generar código
        user = auth.user_repo.find_by_user_id(user_id)
        totp = pyotp.TOTP(user.two_fa_secret)
        code = totp.now()
        print(f"✓ Código TOTP: {code}")
        
        # Verificar código
        is_valid, verification_msg = auth.verify_2fa_code(user_id, code)
        if is_valid:
            print(f"✓ ¡2FA VERIFICADO CORRECTAMENTE!")
            print(f"  El flujo completo funciona")
        else:
            print(f"❌ Código rechazado: {verification_msg}")
    
    elif opcion == "4":
        print("\nOPCIÓN 4: Resetear 2FA (CUIDADO)")
        print("-" * 80)
        username = input("Ingresa usuario a resetear: ").strip()
        
        user = auth.user_repo.find_by_username(username)
        if not user:
            print(f"❌ Usuario '{username}' no encontrado")
            continue
        
        confirm = input(f"¿Deshabilitaremos 2FA para '{username}'? (s/n): ").strip().lower()
        if confirm != 's':
            print("Cancelado")
            continue
        
        user.two_fa_enabled = False
        user.two_fa_secret = None
        
        if auth.user_repo.save(user):
            print(f"✓ 2FA deshabilitado para {username}")
            print(f"  El usuario ahora puede login sin 2FA")
        else:
            print(f"❌ Error al guardar")
    
    else:
        print("❌ Opción inválida")

print("=" * 80)
