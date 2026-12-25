"""Cofre de Senhas v2: gerenciador de senhas self-hosted."""
from cofre._version import __version__

__all__ = ["__version__", "create_app"]


def create_app(*args, **kwargs):
    """Fabrica da aplicação Flask (importação tardia para manter módulos puros testáveis)."""
    from cofre.app import create_app as _create_app

    return _create_app(*args, **kwargs)
