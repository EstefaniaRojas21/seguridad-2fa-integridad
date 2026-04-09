"""
Entidad de Usuario - Modelo de datos para usuarios del sistema.
Encapsula la información del usuario y sus credenciales.
"""

from dataclasses import dataclass, field
from datetime import datetime
from typing import Optional
import uuid


@dataclass
class User:
    """
    Representa un usuario en el sistema.
    
    Atributos:
        user_id: Identificador único del usuario
        username: Nombre de usuario único
        email: Correo electrónico del usuario
        password_hash: Hash seguro de la contraseña (no almacena en texto plano)
        two_fa_secret: Secreto compartido para TOTP (autenticador)
        two_fa_enabled: Flag indicando si 2FA está habilitado
        created_at: Timestamp de creación
        last_login: Timestamp del último acceso
        is_active: Indica si la cuenta está activa
    """
    
    username: str
    email: str
    password_hash: str
    two_fa_secret: Optional[str] = None
    two_fa_enabled: bool = False
    user_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    created_at: datetime = field(default_factory=datetime.now)
    last_login: Optional[datetime] = None
    is_active: bool = True
    failed_login_attempts: int = 0
    locked_until: Optional[datetime] = None
    
    def __repr__(self) -> str:
        return f"User(id={self.user_id}, username={self.username}, 2fa={self.two_fa_enabled})"
    
    def to_dict(self) -> dict:
        """Convierte el usuario a diccionario para serialización."""
        return {
            'user_id': self.user_id,
            'username': self.username,
            'email': self.email,
            'password_hash': self.password_hash,
            'two_fa_secret': self.two_fa_secret,
            'two_fa_enabled': self.two_fa_enabled,
            'created_at': self.created_at.isoformat(),
            'last_login': self.last_login.isoformat() if self.last_login else None,
            'is_active': self.is_active,
            'failed_login_attempts': self.failed_login_attempts,
            'locked_until': self.locked_until.isoformat() if self.locked_until else None,
        }
    
    @staticmethod
    def from_dict(data: dict) -> 'User':
        """Crea un usuario desde un diccionario."""
        return User(
            user_id=data.get('user_id', str(uuid.uuid4())),
            username=data['username'],
            email=data['email'],
            password_hash=data['password_hash'],
            two_fa_secret=data.get('two_fa_secret'),
            two_fa_enabled=data.get('two_fa_enabled', False),
            created_at=datetime.fromisoformat(data['created_at']) if isinstance(data.get('created_at'), str) else data.get('created_at', datetime.now()),
            last_login=datetime.fromisoformat(data['last_login']) if isinstance(data.get('last_login'), str) else data.get('last_login'),
            is_active=data.get('is_active', True),
            failed_login_attempts=data.get('failed_login_attempts', 0),
            locked_until=datetime.fromisoformat(data['locked_until']) if isinstance(data.get('locked_until'), str) else data.get('locked_until'),
        )
