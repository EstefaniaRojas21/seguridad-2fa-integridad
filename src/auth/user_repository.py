"""
Repositorio de Usuarios - Patron Repository para persistencia de datos.
Maneja la carga, almacenamiento y recuperación de usuarios.
"""

import json
import os
from typing import Optional, List
from .user_entity import User
from src.config import USERS_STORAGE_FILE


class UserRepository:
    """
    Repositorio para gestionar la persistencia de usuarios.
    Implementa el patrón Repository para abstraer la capa de datos.
    """
    
    def __init__(self, storage_file: str = USERS_STORAGE_FILE):
        """Inicializa el repositorio con la ruta de almacenamiento."""
        self.storage_file = storage_file
        self._ensure_storage_file_exists()
    
    def _ensure_storage_file_exists(self) -> None:
        """Crea el archivo de almacenamiento si no existe."""
        os.makedirs(os.path.dirname(self.storage_file), exist_ok=True)
        if not os.path.exists(self.storage_file):
            with open(self.storage_file, 'w') as f:
                json.dump([], f)
    
    def save(self, user: User) -> bool:
        """
        Guarda un usuario (crea o actualiza).
        
        Args:
            user: Usuario a guardar
            
        Returns:
            True si se guardó exitosamente, False en caso contrario
        """
        try:
            users = self._load_all_raw()
            
            # Buscar si el usuario ya existe
            user_index = next(
                (i for i, u in enumerate(users) if u['user_id'] == user.user_id),
                None
            )
            
            if user_index is not None:
                # Actualizar usuario existente
                users[user_index] = user.to_dict()
            else:
                # Agregar nuevo usuario
                users.append(user.to_dict())
            
            # Guardar en archivo
            with open(self.storage_file, 'w') as f:
                json.dump(users, f, indent=2)
            
            return True
        except Exception as e:
            print(f"Error al guardar usuario: {e}")
            return False
    
    def find_by_username(self, username: str) -> Optional[User]:
        """
        Busca un usuario por nombre de usuario.
        
        Args:
            username: Nombre de usuario a buscar
            
        Returns:
            Usuario encontrado o None
        """
        users = self._load_all_raw()
        user_data = next(
            (u for u in users if u['username'] == username),
            None
        )
        return User.from_dict(user_data) if user_data else None
    
    def find_by_user_id(self, user_id: str) -> Optional[User]:
        """
        Busca un usuario por ID.
        
        Args:
            user_id: ID del usuario a buscar
            
        Returns:
            Usuario encontrado o None
        """
        users = self._load_all_raw()
        user_data = next(
            (u for u in users if u['user_id'] == user_id),
            None
        )
        return User.from_dict(user_data) if user_data else None
    
    def find_by_email(self, email: str) -> Optional[User]:
        """
        Busca un usuario por correo electrónico.
        
        Args:
            email: Correo electrónico a buscar
            
        Returns:
            Usuario encontrado o None
        """
        users = self._load_all_raw()
        user_data = next(
            (u for u in users if u['email'] == email),
            None
        )
        return User.from_dict(user_data) if user_data else None
    
    def get_all_users(self) -> List[User]:
        """Obtiene todos los usuarios del sistema."""
        users_raw = self._load_all_raw()
        return [User.from_dict(u) for u in users_raw]
    
    def delete_user(self, user_id: str) -> bool:
        """
        Elimina un usuario.
        
        Args:
            user_id: ID del usuario a eliminar
            
        Returns:
            True si se eliminó exitosamente
        """
        try:
            users = self._load_all_raw()
            users = [u for u in users if u['user_id'] != user_id]
            
            with open(self.storage_file, 'w') as f:
                json.dump(users, f, indent=2)
            
            return True
        except Exception as e:
            print(f"Error al eliminar usuario: {e}")
            return False
    
    def user_exists(self, username: str) -> bool:
        """Verifica si un usuario existe."""
        return self.find_by_username(username) is not None
    
    def _load_all_raw(self) -> List[dict]:
        """Carga todos los usuarios como diccionarios raw."""
        try:
            with open(self.storage_file, 'r') as f:
                return json.load(f)
        except (json.JSONDecodeError, FileNotFoundError):
            return []
