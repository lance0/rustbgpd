"""ExaBGP 4.2.25 neighbor adapter."""
from .exa import config, routes, start

__all__ = ['IMAGE', 'VERSION', 'config', 'routes', 'start']

VERSION = '4.2.25'
IMAGE = 'rustbgpd-older-exa:4.2.25'
