"""
Inicializador del módulo de autenticación.
Expone las interfaces públicas del sistema de autenticación.
"""

from .authenticator import AuthenticationManager
from .two_factor_authenticator import TwoFactorAuthenticator
from .password_manager import PasswordManager
from .user_repository import UserRepository
from .user_entity import User

__all__ = [
    'AuthenticationManager',
    'TwoFactorAuthenticator',
    'PasswordManager',
    'UserRepository',
    'User',
]
