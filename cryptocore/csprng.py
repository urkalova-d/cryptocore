"""Криптографически стойкий генератор случайных байтов (os.urandom)."""
from src.csprng import generate_random_bytes

__all__ = ["generate_random_bytes"]
