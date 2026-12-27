"""Build local test images from checksum-pinned upstream archives."""
import subprocess

DEBIAN = 'debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e'


def build(tag, dockerfile):
    name = 'rustbgpd-older-' + tag
    if subprocess.run(['docker', 'image', 'inspect', name], capture_output=True).returncode:
        subprocess.run(['docker', 'build', '-t', name, '-'], input=dockerfile, text=True, check=True)
    return name
