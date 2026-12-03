#!/usr/bin/env python3
"""Actual CLI-to-CLI SOCKS5 HTTPS integration; CI local loopback ONLY.

No synthetic socketlab relay substitutes, no real devices or network targets.
Each scenario uses one fresh server process, one client process, and one
TLS-wrapped stdlib HTTP target. curl does not retry HTTP.
"""
import contextlib
import hashlib
import http.server
import json
import os
from pathlib import Path
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time

CLIENT = os.environ.get("QIMEN_CLIENT_BIN", "/tmp/qimen-client-e2e")
SERVER = os.environ.get("QIMEN_SERVER_BIN", "/tmp/qimen-server-e2e")
RESPONSE = bytes(((i * 37 + 11) % 251 for i in range(120_000)))
POST_BODY = bytes(((i * 29 + 17) % 251 for i in range(100_000)))
EXPECTED_SHA = hashlib.sha256(RESPONSE).hexdigest()
TOKEN = "CI-LOCAL-SESSION-TOKEN-ONLY"

def choose_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]

def wait_log(process, path, text, seconds=7):
    until = time.monotonic() + seconds
    while time.monotonic() < until:
        if path.exists() and text in path.read_text(errors="replace"):
            return
        if process.poll() is not None:
            raise AssertionError(f"process exited before {text}: {path.read_text(errors='replace')[-2000:]}")
        time.sleep(0.03)
    raise AssertionError(f"timeout waiting for {text}: {path.read_text(errors='replace')[-2000:]}")

class Target(http.server.ThreadingHTTPServer):
    daemon_threads = True
    def __init__(self, addr, handler):
        super().__init__(addr, handler)
        self.tcp_accepts = 0
        self.http_requests = 0
        self.post_requests = 0
        self.bad_post = 0
    def get_request(self):
        conn, peer = super().get_request()
        self.tcp_accepts += 1
        return conn, peer

class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *args):
        pass
    def serve_body(self):
        self.send_response(200)
        self.send_header("Content-Type", "application/octet-stream")
        self.send_header("Content-Length", str(len(RESPONSE)))
        self.send_header("Connection", "close")
        self.end_headers()
        try:
            self.wfile.write(RESPONSE)
            self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, ssl.SSLError):
            pass
    def do_GET(self):
        self.server.http_requests += 1
        self.serve_body()
    def do_POST(self):
        self.server.http_requests += 1
        self.server.post_requests += 1
        amount = int(self.headers.get("Content-Length", "-1"))
        data = self.rfile.read(amount) if 0 <= amount <= 2_000_000 else b""
        if data != POST_BODY:
            self.server.bad_post += 1
            self.send_error(400)
            return
        self.serve_body()

@contextlib.contextmanager
def run_service(binary, config_path, logfile):
    with open(logfile, "w") as log:
        process = subprocess.Popen([binary, "--config", str(config_path)], stdout=log, stderr=subprocess.STDOUT)
        try:
            yield process
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=3)

def make_cert(directory):
    cert = directory / "test.crt"
    key = directory / "test.key"
    subprocess.run([
        "openssl", "req", "-x509", "-newkey", "rsa:2048",
        "-keyout", str(key), "-out", str(cert), "-nodes", "-days", "1",
        "-subj", "/CN=localhost",
        "-addext", "subjectAltName=IP:127.0.0.1,DNS:localhost",
    ], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    return cert, key

def scenario(name, direction="", at=0, udp_blackhole=False, fail_backup=False, method="GET", expect=True, auth_error=""):
    with tempfile.TemporaryDirectory(prefix="qimen-e2e-") as root:
        folder = Path(root)
        cert, key = make_cert(folder)
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        tls.load_cert_chain(certfile=str(cert), keyfile=str(key))
        target = Target(("127.0.0.1", 0), Handler)
        target.socket = tls.wrap_socket(target.socket, server_side=True)
        target_port = target.server_address[1]
        worker = threading.Thread(target=target.serve_forever, daemon=True)
        worker.start()
        try:
            relay_port = choose_port()
            socks_port = choose_port()
            relay_addr = f"127.0.0.1:{relay_port}"
            socks_addr = f"127.0.0.1:{socks_port}"
            server_config = {
                "listen": relay_addr,
                "udp_listen": relay_addr,
                "entry_resume": True,
                "entry_udp_blackhole": udp_blackhole,
                "entry_fault_direction": direction,
                "entry_fault_after": at,
                "entry_fail_backup": fail_backup,
                "token": TOKEN,
                "tls_certificate_pem": cert.read_text(),
                "tls_private_key_pem": key.read_text(),
            }
            client_config = {
                "listen": socks_addr,
                "http_listen": "",
                "servers": [relay_addr],
                "entry_resume": True,
                "transport_mode": "quic",
                "token": TOKEN,
                "tls_ca_pem": cert.read_text(),
                "tls_server_name": "localhost",
                "dial_timeout": "2s",
            }
            if auth_error == "token":
                client_config["token"] = "CI-LOCAL-INCORRECT-SESSION-TOKEN"
            if auth_error == "certificate":
                other_cert = folder / "wrong.crt"
                other_key = folder / "wrong.key"
                subprocess.run([
                    "openssl","req","-x509","-newkey","rsa:2048",
                    "-keyout",str(other_key),"-out",str(other_cert),
                    "-nodes","-days","1","-subj","/CN=localhost",
                    "-addext","subjectAltName=IP:127.0.0.1,DNS:localhost"
                ],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
                client_config["tls_ca_pem"] = other_cert.read_text()
            s_cfg = folder / "server.json"
            c_cfg = folder / "client.json"
            s_cfg.write_text(json.dumps(server_config))
            c_cfg.write_text(json.dumps(client_config))
            server_log = folder / "server.log"
            client_log = folder / "client.log"
            with run_service(SERVER, s_cfg, server_log) as server_process:
                wait_log(server_process, server_log, "ENTRY_MODE server started")
                with run_service(CLIENT, c_cfg, client_log) as client_process:
                    wait_log(client_process, client_log, "QIMEN SOCKS5 listening")
                    output_path = folder / "response.bin"
                    command = [
                        "curl", "--silent", "--show-error", "--fail", "--http1.1",
                        "--retry", "0", "--max-time", "5", "--connect-timeout", "3",
                        "--noproxy", "", "--socks5-hostname", socks_addr,
                        "--cacert", str(cert),
                        "--output", str(output_path),
                    ]
                    if method == "POST":
                        postfile = folder / "post.data"
                        postfile.write_bytes(POST_BODY)
                        command += ["--request", "POST", "--data-binary", f"@{postfile}"]
                    command += [f"https://127.0.0.1:{target_port}/test"]
                    began = time.monotonic()
                    completed = subprocess.run(command, stdout=subprocess.PIPE,
                                               stderr=subprocess.PIPE, timeout=8)
                    elapsed = round((time.monotonic() - began) * 1000)
                    body = output_path.read_bytes() if output_path.exists() else b""
                    good = (completed.returncode == 0 and body == RESPONSE)
                    if good != expect:
                        raise AssertionError(
                            f"{name}: success={good} expected={expect}; curl rc={completed.returncode}, "
                            f"bytes={len(body)}; curl_err={completed.stderr.decode(errors='replace')[-700:]}; "
                            f"serverlog={server_log.read_text(errors='replace')[-1200:]}; "
                            f"clientlog={client_log.read_text(errors='replace')[-2500:]}"
                        )
                    # Neither the HTTPS client nor QIMEN is allowed to issue a
                    # second CONNECT or target TCP dial to hide failed resume.
                    accepts = client_log.read_text(errors="replace").count("ENTRY_SOCKS_ACCEPT")
                    events = [line for line in client_log.read_text(errors="replace").splitlines()
                              if "ENTRY_PATH_JSON" in line]
                    tcp_attach = sum("path=tcp" in line and "event=attach" in line for line in events)
                    tcp_resume = sum("path=tcp" in line and "event=resume" in line for line in events)
                    dedup_bytes = sum(
                        int(line.split(" sent=")[1].split()[0])
                        for line in events if "event=duplicate-suppressed" in line
                    )
                    initial_fallbacks = tcp_attach if udp_blackhole else 0
                    assert accepts == 1, (name, "SOCKS connection count", accepts)
                    wanted_target = 0 if auth_error else 1
                    assert target.tcp_accepts == wanted_target, (name, "target TCP dial count", target.tcp_accepts)
                    assert target.http_requests == wanted_target, (name, "HTTP application replay", target.http_requests)
                    assert target.bad_post == 0
                    if method == "POST":
                        assert target.post_requests == 1, (name, "POST replay", target.post_requests)
                    if direction and expect:
                        assert tcp_resume == 1, (name, "missing live QUIC->TCP resume", events[-15:])
                    if direction == "ack-down":
                        assert dedup_bytes == 4096, (name, "ACK-loss dedup bytes", dedup_bytes)
                    if udp_blackhole:
                        assert tcp_attach == 1, (name, "missing initial TCP fallback", events[-12:])
                        assert tcp_resume == 0
                    if not direction and not udp_blackhole:
                        assert tcp_resume == 0 and tcp_attach == 0
                    if fail_backup or auth_error:
                        assert tcp_resume == 0
                    if auth_error:
                        assert tcp_attach == 0, (name, "invalid authentication caused TCP downgrade")
                    record = {
                        "case": name, "ok": good, "expected_ok": expect,
                        "response_bytes": len(body), "response_sha256": hashlib.sha256(body).hexdigest(),
                        "socks_accepts": accepts, "target_tcp_dials": target.tcp_accepts,
                        "http_requests": target.http_requests, "post_requests": target.post_requests,
                        "tcp_initial_fallbacks": initial_fallbacks, "tcp_resumes": tcp_resume,
                        "duplicate_suppressed_bytes": dedup_bytes,
                        "elapsed_ms": elapsed,
                    }
                    print("ENTRY_E2E_JSON " + json.dumps(record, sort_keys=True), flush=True)
                    for event in events:
                        print("ENTRY_PATH_RAW " + event[-300:], flush=True)
        finally:
            target.shutdown()
            target.server_close()
            worker.join(timeout=2)

def receive_exact(sock, n):
    data = bytearray()
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        if not chunk:
            raise AssertionError(f"premature SOCKS close after {len(data)} of {n} bytes")
        data.extend(chunk)
    return bytes(data)

def halfclose_case():
    with tempfile.TemporaryDirectory(prefix="qimen-halfclose-") as root:
        folder = Path(root)
        cert, key = make_cert(folder)
        target_listener = socket.socket()
        target_listener.bind(("127.0.0.1", 0))
        target_listener.listen(2)
        port = target_listener.getsockname()[1]
        results = {"target_connections": 0, "request": b""}
        def serve_target():
            try:
                target_listener.settimeout(4)
                target_sock, peer = target_listener.accept()
                results["target_connections"] += 1
                with target_sock:
                    target_sock.settimeout(4)
                    chunks = []
                    while True:
                        b = target_sock.recv(4096)
                        if not b: break
                        chunks.append(b)
                    results["request"] = b"".join(chunks)
                    target_sock.sendall(b"reply-after-tcp-fin")
                    target_sock.shutdown(socket.SHUT_WR)
            except Exception as ex:
                results["error"] = str(ex)
        thread = threading.Thread(target=serve_target, daemon=True)
        thread.start()
        relay_port = choose_port()
        socks_port = choose_port()
        relay = f"127.0.0.1:{relay_port}"
        socks = f"127.0.0.1:{socks_port}"
        server_cfg = folder / "server.json"
        client_cfg = folder / "client.json"
        server_cfg.write_text(json.dumps({
            "listen":relay,"udp_listen":relay,"entry_resume":True,
            "token":TOKEN,"tls_certificate_pem":cert.read_text(),
            "tls_private_key_pem":key.read_text()
        }))
        client_cfg.write_text(json.dumps({
            "listen":socks,"http_listen":"","servers":[relay],
            "entry_resume":True,"transport_mode":"quic","token":TOKEN,
            "tls_ca_pem":cert.read_text(),"tls_server_name":"localhost"
        }))
        server_log=folder/"server.log"
        client_log=folder/"client.log"
        try:
            with run_service(SERVER, server_cfg, server_log) as server_process:
                wait_log(server_process, server_log, "ENTRY_MODE server started")
                with run_service(CLIENT, client_cfg, client_log) as client_process:
                    wait_log(client_process, client_log, "QIMEN SOCKS5 listening")
                    with socket.create_connection(("127.0.0.1", socks_port), timeout=3) as sock:
                        sock.settimeout(4)
                        sock.sendall(b"\x05\x01\x00")
                        assert receive_exact(sock, 2) == b"\x05\x00"
                        req = b"\x05\x01\x00\x01" + socket.inet_aton("127.0.0.1") + port.to_bytes(2, "big")
                        sock.sendall(req)
                        reply = receive_exact(sock, 10)
                        assert reply[:2] == b"\x05\x00",reply
                        sock.sendall(b"one-direction-finished")
                        sock.shutdown(socket.SHUT_WR)
                        response = bytearray()
                        while True:
                            chunk = sock.recv(4096)
                            if not chunk: break
                            response.extend(chunk)
                    assert bytes(response) == b"reply-after-tcp-fin", response
                    thread.join(timeout=3)
                    assert results.get("target_connections") == 1, results
                    assert results.get("request") == b"one-direction-finished", results
                    assert client_log.read_text().count("ENTRY_SOCKS_ACCEPT") == 1
                    print("ENTRY_HALF_CLOSE_JSON " + json.dumps({
                        "case":"same-SOCKS-target-TCP-half-close",
                        "success":True,"target_connections":1,
                        "socks_accepts":1,"reply":bytes(response).decode()
                    }), flush=True)
        finally:
            target_listener.close()
            thread.join(timeout=2)

def main():
    scenarios = [
        ("get-healthy", "", 0, False, False, "GET", True),
        ("post-healthy", "", 0, False, False, "POST", True),
        ("udp-blackhole-fallback", "", 0, True, False, "GET", True),
        ("get-quic-interrupt", "down", 32768, False, False, "GET", True),
        ("post-quic-interrupt", "up", 16384, False, False, "POST", True),
        ("both-paths-fail", "down", 32768, False, True, "GET", False),
        ("wrong-token", "", 0, False, False, "GET", False, "token"),
        ("wrong-certificate", "", 0, False, False, "GET", False, "certificate"),
        ("get-ack-loss", "ack-down", 32768, False, False, "GET", True),
    ]
    if os.environ.get("QIMEN_WINDOWS_SUBSET") == "1":
        wanted = {"get-healthy", "udp-blackhole-fallback", "get-quic-interrupt", "post-quic-interrupt", "both-paths-fail"}
        scenarios = [args for args in scenarios if args[0] in wanted]
    for args in scenarios:
        scenario(*args)
    if os.environ.get("QIMEN_WINDOWS_SUBSET") != "1":
        halfclose_case()
    print(f"ENTRY_E2E_DONE scenarios={len(scenarios) + (0 if os.environ.get('QIMEN_WINDOWS_SUBSET') == '1' else 1)}", flush=True)

if __name__ == "__main__":
    main()
