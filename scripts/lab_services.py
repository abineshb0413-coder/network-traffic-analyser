"""Start small local lab services that act as the 'target' host."""
import socket, threading, http.server, socketserver, time, sys

class Login(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200); self.end_headers(); self.wfile.write(b"<form method=post>login</form>")
    def do_POST(self):
        self.rfile.read(int(self.headers.get('Content-Length', 0)))
        self.send_response(302); self.send_header("Location", "/home"); self.end_headers()
    def log_message(self, *a): pass

def banner_server(port, banner):
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("127.0.0.1", port)); s.listen(50)
    while True:
        c, _ = s.accept()
        try:
            c.sendall(banner); c.settimeout(1); c.recv(1024)
        except Exception: pass
        c.close()

socketserver.TCPServer.allow_reuse_address = True
threading.Thread(target=lambda: socketserver.ThreadingTCPServer(("127.0.0.1", 8080), Login).serve_forever(), daemon=True).start()
for p, b in [(21, b"220 (vsFTPd 3.0.3)\r\n"), (23, b"Ubuntu 24.04 LTS\r\nlogin: "),
             (4444, b"ok\n"), (3306, b"5.7.33-mysql\x00")]:
    threading.Thread(target=banner_server, args=(p, b), daemon=True).start()
print("services up", flush=True)
time.sleep(int(sys.argv[1]) if len(sys.argv) > 1 else 300)
