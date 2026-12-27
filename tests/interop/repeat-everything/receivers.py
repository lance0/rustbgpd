"""Repeatable RTR cache, BMP collector departure and gRPC TLS certificate cycles."""

import ipaddress
import json
import os
import socket
import ssl
import struct
import threading
import time
from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

OPERATOR_PRINCIPAL = "rustbgpd://operator/repetition"
RTR_SESSION_ID = 1
RTR_REFRESH = 3600
RTR_RETRY = 1
RTR_EXPIRE = 7200

_STATES = {}


def _shutdown(sock):
    try:
        sock.shutdown(socket.SHUT_RDWR)
    except OSError:
        pass


def _close_socket(sock):
    if sock is None:
        return
    _shutdown(sock)
    try:
        sock.close()
    except OSError:
        pass


def _wait_locked(cv, predicate, timeout, what, error):
    deadline = time.monotonic() + timeout
    while True:
        failure = error()
        if failure:
            raise RuntimeError(f"{what}: background server failed: {failure}")
        if predicate():
            return
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError(f"timed out waiting for {what}")
        cv.wait(min(remaining, 0.5))


def _bind_listener(lab):
    port = lab.port()
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("127.0.0.1", port))
    sock.listen(16)
    return port, sock


class RtrCacheServer:
    def __init__(self, listener):
        self.listener = listener
        self.cv = threading.Condition(threading.Lock())
        self.thread = None
        self.stop = False
        self.error = None
        self.conn = None
        self.generation = 0
        self.served_generation = 0
        self.serial = 0

    def start(self):
        self.listener.settimeout(0.2)
        self.thread = threading.Thread(target=self._run, name="repeat-rtr", daemon=True)
        self.thread.start()

    def close(self):
        with self.cv:
            self.stop = True
            conn = self.conn
            self.cv.notify_all()
        _close_socket(conn)
        try:
            self.listener.close()
        except OSError:
            pass
        if self.thread is not None:
            self.thread.join(timeout=5)
            if self.thread.is_alive():
                raise RuntimeError("RTR mock server thread did not stop")

    def _error(self):
        return self.error

    def _run(self):
        try:
            while True:
                with self.cv:
                    if self.stop:
                        return
                try:
                    conn, _ = self.listener.accept()
                except socket.timeout:
                    continue
                except OSError:
                    with self.cv:
                        if self.stop:
                            return
                    raise
                self._serve(conn)
        except BaseException as exc:
            with self.cv:
                if not self.stop:
                    self.error = f"{type(exc).__name__}: {exc}"
                self.cv.notify_all()

    def _serve(self, conn):
        with self.cv:
            if self.stop:
                _close_socket(conn)
                return
            self.generation += 1
            generation = self.generation
            self.conn = conn
            self.cv.notify_all()
        conn.settimeout(0.5)
        buffer = bytearray()
        try:
            while True:
                with self.cv:
                    if self.stop:
                        return
                try:
                    chunk = conn.recv(4096)
                except socket.timeout:
                    continue
                except OSError:
                    return
                if not chunk:
                    return
                buffer.extend(chunk)
                while True:
                    version = self._take_query(buffer)
                    if version is None:
                        break
                    with self.cv:
                        next_serial = self.serial + 1
                    response = self._response(version, next_serial)
                    try:
                        conn.sendall(response)
                    except OSError:
                        with self.cv:
                            if self.stop:
                                return
                        raise
                    with self.cv:
                        self.serial = next_serial
                        self.served_generation = generation
                        self.cv.notify_all()
        finally:
            _close_socket(conn)
            with self.cv:
                if self.conn is conn:
                    self.conn = None
                self.cv.notify_all()

    def _take_query(self, buffer):
        if len(buffer) < 8:
            return None
        version, pdu_type, session_id, length = struct.unpack("!BBHI", bytes(buffer[:8]))
        if version not in (1, 2):
            raise ValueError(f"unexpected RTR version {version}")
        if length < 8 or length > 65535:
            raise ValueError(f"invalid RTR PDU length {length}")
        if len(buffer) < length:
            return None
        del buffer[:length]
        if pdu_type == 2:
            if length != 8:
                raise ValueError(f"Reset Query length {length}")
            return version
        if pdu_type == 1:
            if length != 12:
                raise ValueError(f"Serial Query length {length}")
            if session_id != RTR_SESSION_ID:
                raise ValueError(f"Serial Query session {session_id}, expected {RTR_SESSION_ID}")
            return version
        raise ValueError(f"unexpected RTR PDU type {pdu_type}")

    def _response(self, version, serial):
        cache_response = struct.pack("!BBHI", version, 3, RTR_SESSION_ID, 8)
        end_of_data = struct.pack(
            "!BBHIIIII",
            version,
            7,
            RTR_SESSION_ID,
            24,
            serial,
            RTR_REFRESH,
            RTR_RETRY,
            RTR_EXPIRE,
        )
        return cache_response + end_of_data

    def _wait_ready_locked(self):
        _wait_locked(
            self.cv,
            lambda: self.conn is not None
            and self.generation >= 1
            and self.served_generation == self.generation
            and self.serial >= 1,
            10,
            "initial RTR cache session",
            self._error,
        )

    def wait_ready(self):
        with self.cv:
            self._wait_ready_locked()
            return self.serial

    def cycle(self):
        with self.cv:
            self._wait_ready_locked()
            old_generation = self.generation
            old_serial = self.serial
            conn = self.conn
        _shutdown(conn)
        with self.cv:
            _wait_locked(
                self.cv,
                lambda: self.generation > old_generation
                and self.served_generation == self.generation
                and self.serial > old_serial,
                12,
                "RTR cache reconnect",
                self._error,
            )
            return self.serial


class BmpCollectorServer:
    def __init__(self, listener):
        self.listener = listener
        self.cv = threading.Condition(threading.Lock())
        self.thread = None
        self.stop = False
        self.error = None
        self.conn = None
        self.generation = 0
        self.ready_generation = 0

    def start(self):
        self.listener.settimeout(0.2)
        self.thread = threading.Thread(target=self._run, name="repeat-bmp", daemon=True)
        self.thread.start()

    def close(self):
        with self.cv:
            self.stop = True
            conn = self.conn
            self.cv.notify_all()
        _close_socket(conn)
        try:
            self.listener.close()
        except OSError:
            pass
        if self.thread is not None:
            self.thread.join(timeout=5)
            if self.thread.is_alive():
                raise RuntimeError("BMP mock server thread did not stop")

    def _error(self):
        return self.error

    def _run(self):
        try:
            while True:
                with self.cv:
                    if self.stop:
                        return
                try:
                    conn, _ = self.listener.accept()
                except socket.timeout:
                    continue
                except OSError:
                    with self.cv:
                        if self.stop:
                            return
                    raise
                self._serve(conn)
        except BaseException as exc:
            with self.cv:
                if not self.stop:
                    self.error = f"{type(exc).__name__}: {exc}"
                self.cv.notify_all()

    def _serve(self, conn):
        with self.cv:
            if self.stop:
                _close_socket(conn)
                return
            self.generation += 1
            generation = self.generation
            self.conn = conn
            self.cv.notify_all()
        conn.settimeout(0.5)
        try:
            header = self._recv_exact(conn, 6)
            if header is None:
                # Doctor checks reachability by connecting and closing without
                # sending a frame. Only a complete Initiation satisfies cycle().
                return
            version = header[0]
            length = struct.unpack("!I", header[1:5])[0]
            msg_type = header[5]
            if version != 3:
                raise ValueError(f"BMP Initiation version {version}, expected 3")
            if msg_type != 4:
                raise ValueError(f"BMP first message type {msg_type}, expected Initiation")
            if length < 10 or length > 4096:
                raise ValueError(f"BMP Initiation length {length}")
            body = self._recv_exact(conn, length - 6)
            if body is None:
                with self.cv:
                    if self.stop:
                        return
                raise ConnectionError("BMP collector closed inside Initiation")
            with self.cv:
                self.ready_generation = generation
                self.cv.notify_all()
            while True:
                with self.cv:
                    if self.stop:
                        return
                try:
                    data = conn.recv(4096)
                except socket.timeout:
                    continue
                except OSError:
                    return
                if not data:
                    return
        finally:
            _close_socket(conn)
            with self.cv:
                if self.conn is conn:
                    self.conn = None
                self.cv.notify_all()

    def _recv_exact(self, conn, count):
        data = bytearray()
        while len(data) < count:
            with self.cv:
                if self.stop:
                    return None
            try:
                chunk = conn.recv(count - len(data))
            except socket.timeout:
                continue
            except OSError:
                return None
            if not chunk:
                if data:
                    raise ConnectionError("truncated BMP frame")
                return None
            data.extend(chunk)
        return bytes(data)

    def _wait_ready_locked(self):
        _wait_locked(
            self.cv,
            lambda: self.conn is not None
            and self.generation >= 1
            and self.ready_generation == self.generation,
            10,
            "initial BMP collector session",
            self._error,
        )

    def cycle(self):
        with self.cv:
            self._wait_ready_locked()
            old_generation = self.generation
            conn = self.conn
        _shutdown(conn)
        with self.cv:
            _wait_locked(
                self.cv,
                lambda: self.generation > old_generation
                and self.ready_generation == self.generation
                and self.conn is not None,
                12,
                "BMP collector reconnect",
                self._error,
            )


def _atomic_write(path, data):
    temporary = path.with_name(f".{path.name}.{os.getpid()}.{threading.get_ident()}.tmp")
    descriptor = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(data)
    except BaseException:
        try:
            os.unlink(temporary)
        except OSError:
            pass
        raise
    os.replace(temporary, path)


def _pem_certificate(certificate):
    return certificate.public_bytes(serialization.Encoding.PEM)


def _pem_key(key):
    return key.private_bytes(
        serialization.Encoding.PEM,
        serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption(),
    )


def _key_usage(certificate_sign=False):
    return x509.KeyUsage(
        digital_signature=True,
        content_commitment=False,
        key_encipherment=False,
        data_encipherment=False,
        key_agreement=False,
        key_cert_sign=certificate_sign,
        crl_sign=certificate_sign,
        encipher_only=False,
        decipher_only=False,
    )


def _create_ca(directory):
    now = datetime.now(timezone.utc)
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name(
        [
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "rustbgpd repeat"),
            x509.NameAttribute(NameOID.COMMON_NAME, "rustbgpd repeat CA"),
        ]
    )
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(_key_usage(certificate_sign=True), critical=True)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(key.public_key()), critical=False)
        .sign(key, hashes.SHA256())
    )
    _atomic_write(directory / "ca.pem", _pem_certificate(certificate))
    return key, certificate, name


def _create_client(directory, ca_key, ca_cert, ca_name):
    now = datetime.now(timezone.utc)
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "receivers client")])
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(ca_name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(_key_usage(), critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.CLIENT_AUTH]), critical=False)
        .add_extension(x509.SubjectAlternativeName([x509.UniformResourceIdentifier(OPERATOR_PRINCIPAL)]), critical=False)
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .add_extension(
            x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),
            critical=False,
        )
        .sign(ca_key, hashes.SHA256())
    )
    _atomic_write(directory / "client.pem", _pem_certificate(certificate))
    _atomic_write(directory / "client.key", _pem_key(key))


def _create_server(ca_key, ca_name):
    now = datetime.now(timezone.utc)
    key = ec.generate_private_key(ec.SECP256R1())
    serial = x509.random_serial_number()
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    certificate = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(ca_name)
        .public_key(key.public_key())
        .serial_number(serial)
        .not_valid_before(now - timedelta(minutes=5))
        .not_valid_after(now + timedelta(days=30))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(_key_usage(), critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(
            x509.SubjectAlternativeName(
                [
                    x509.DNSName("localhost"),
                    x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
                ]
            ),
            critical=False,
        )
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
        .sign(ca_key, hashes.SHA256())
    )
    return key, certificate, serial


class _State:
    def __init__(self, lab):
        self.lab = lab
        self.directory = lab.state / "receivers"
        self.directory.mkdir(mode=0o700, exist_ok=True)
        os.chmod(self.directory, 0o700)
        self.rtr_port, rtr_listener = _bind_listener(lab)
        self.bmp_port, bmp_listener = _bind_listener(lab)
        self.tls_port = lab.port()
        self.rtr = RtrCacheServer(rtr_listener)
        self.bmp = BmpCollectorServer(bmp_listener)
        self.started = False
        self.closed = False

        self.ca_path = self.directory / "ca.pem"
        self.client_cert_path = self.directory / "client.pem"
        self.client_key_path = self.directory / "client.key"
        self.server_cert_path = self.directory / "server.pem"
        self.server_key_path = self.directory / "server.key"
        self.ca_key, self.ca_cert, self.ca_name = _create_ca(self.directory)
        _create_client(self.directory, self.ca_key, self.ca_cert, self.ca_name)
        key, certificate, self.server_serial = _create_server(self.ca_key, self.ca_name)
        _atomic_write(self.server_cert_path, _pem_certificate(certificate))
        _atomic_write(self.server_key_path, _pem_key(key))

    @property
    def rtr_address(self):
        return f"127.0.0.1:{self.rtr_port}"

    @property
    def bmp_address(self):
        return f"127.0.0.1:{self.bmp_port}"

    def start(self):
        if self.closed:
            raise RuntimeError("receivers state already closed")
        if not self.started:
            self.rtr.start()
            self.bmp.start()
            self.started = True

    def close(self):
        if self.closed:
            return
        self.closed = True
        errors = []
        for server in (self.rtr, self.bmp):
            try:
                server.close()
            except BaseException as exc:
                errors.append(exc)
        if errors:
            raise errors[0]

    def rtr_serial_seen(self, serial):
        response = self.lab.rpc("ListCaches")
        for cache in response.caches:
            if cache.address != self.rtr_address:
                continue
            if not cache.connected:
                return False
            if not cache.HasField("accepted"):
                return False
            return cache.accepted.serial == serial
        return False

    def rotate_server_certificate(self):
        key, certificate, serial = _create_server(self.ca_key, self.ca_name)
        _atomic_write(self.server_cert_path, _pem_certificate(certificate))
        _atomic_write(self.server_key_path, _pem_key(key))
        self.server_serial = serial
        reload_response = self.lab.reload()
        record = reload_response.record
        outcome = getattr(record, "outcome", "")
        if outcome != "complete":
            reason = getattr(record, "reason_code", "")
            detail = getattr(record, "failure_detail", "")
            raise RuntimeError(
                f"SIGHUP credential reload failed: outcome={outcome!r} "
                f"reason={reason!r} detail={detail!r}"
            )
        last_error = None

        def presented_new_certificate():
            nonlocal last_error
            try:
                peer_serial = self._handshake_serial()
            except Exception as exc:
                last_error = exc
                return False
            if peer_serial != serial:
                last_error = RuntimeError(
                    f"server presented certificate serial {peer_serial:#x}, expected {serial:#x}"
                )
                return False
            return True

        try:
            if not self.lab.wait(presented_new_certificate):
                raise RuntimeError("TLS handshake did not present the rotated certificate")
        except TimeoutError as exc:
            raise RuntimeError(
                f"TLS handshake did not present the rotated certificate: {last_error}"
            ) from exc

    def _handshake_serial(self):
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.minimum_version = ssl.TLSVersion.TLSv1_3
        context.maximum_version = ssl.TLSVersion.TLSv1_3
        context.verify_mode = ssl.CERT_REQUIRED
        context.load_verify_locations(cafile=str(self.ca_path))
        context.load_cert_chain(
            certfile=str(self.client_cert_path),
            keyfile=str(self.client_key_path),
        )
        context.set_alpn_protocols(["h2"])
        with socket.create_connection(("127.0.0.1", self.tls_port), timeout=5) as raw:
            with context.wrap_socket(raw, server_hostname="localhost") as tls:
                selected = tls.selected_alpn_protocol()
                if selected != "h2":
                    raise RuntimeError(f"TLS ALPN selected {selected!r}, expected 'h2'")
                der = tls.getpeercert(binary_form=True)
                return x509.load_der_x509_certificate(der).serial_number


def _state(lab):
    key = id(lab)
    state = _STATES.get(key)
    if state is None:
        state = _State(lab)
        _STATES[key] = state
        lab.defer(lambda: _cleanup(lab, key, state))
    return state


def _cleanup(lab, key, state):
    try:
        state.close()
    finally:
        _STATES.pop(key, None)


def config(lab):
    state = _state(lab)
    return f'''
[rpki]
[[rpki.cache_servers]]
address = "{state.rtr_address}"
refresh_interval = {RTR_REFRESH}
retry_interval = {RTR_RETRY}
expire_interval = {RTR_EXPIRE}

[bmp]
sys_name = "rustbgpd-repeat"
[[bmp.collectors]]
address = "{state.bmp_address}"
reconnect_interval = 1
monitor = ["rib_in_pre"]
'''


def telemetry(lab):
    state = _state(lab)
    return f'''
[global.telemetry.grpc_tcp]
address = "127.0.0.1:{state.tls_port}"
tls_cert_file = {json.dumps(str(state.server_cert_path))}
tls_key_file = {json.dumps(str(state.server_key_path))}
tls_client_ca_file = {json.dumps(str(state.ca_path))}
'''


def setup(lab):
    state = _state(lab)
    state.start()
    serial = state.rtr.wait_ready()
    lab.wait(lambda: state.rtr_serial_seen(serial))
    with state.bmp.cv:
        state.bmp._wait_ready_locked()


def operations(lab):
    state = _state(lab)

    def rtr_cache_connection():
        serial = state.rtr.cycle()
        try:
            lab.wait(lambda: state.rtr_serial_seen(serial))
        except TimeoutError as exc:
            raise RuntimeError(
                f"RTR cache did not accept End of Data serial {serial}: {exc}"
            ) from exc

    def bmp_collector_departure():
        state.bmp.cycle()

    def tls_cert_replacement():
        state.rotate_server_certificate()

    return {
        "lab:rtr-cache-connection": rtr_cache_connection,
        "lab:bmp-collector-departure": bmp_collector_departure,
        "lab:tls-cert-replacement": tls_cert_replacement,
    }
