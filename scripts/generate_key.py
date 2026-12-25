#!/usr/bin/env python3
"""Gera uma chave Fernet (apenas para testes do importador legado; não é usada pelo app v2)."""
from cryptography.fernet import Fernet

print(Fernet.generate_key().decode())
