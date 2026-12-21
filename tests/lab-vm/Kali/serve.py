#!/usr/bin/env python3
# Serves the lab payloads on port 8000 and receives the exfiltration.
# It prints nothing but its start line.
import http.server
import os
import socketserver

ROOT = os.path.dirname(os.path.abspath(__file__))
PAY = os.path.join(ROOT, 'payloads')
LOOT = os.path.join(ROOT, 'loot')
LOG = os.path.join(ROOT, 'serve.log')
os.makedirs(PAY, exist_ok=True)
os.makedirs(LOOT, exist_ok=True)

count = 0


class Handler(http.server.SimpleHTTPRequestHandler):
    def __init__(self, *a, **k):
        super().__init__(*a, directory=PAY, **k)

    def log_message(self, fmt, *args):
        with open(LOG, 'a') as f:
            f.write('%s %s\n' % (self.address_string(), fmt % args))

    def save(self):
        global count
        length = int(self.headers.get('Content-Length') or 0)
        body = self.rfile.read(length)
        count += 1
        name = self.path.strip('/').replace('/', '_') or 'root'
        fn = os.path.join(LOOT, '%d-%s.bin' % (count, name))
        with open(fn, 'wb') as f:
            f.write(body)
        with open(LOG, 'a') as f:
            f.write('%s %s %s %d bytes -> %s\n' % (self.address_string(), self.command, self.path, len(body), fn))
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b'OK')

    def do_PUT(self):
        self.save()

    def do_POST(self):
        self.save()


socketserver.TCPServer.allow_reuse_address = True
with socketserver.TCPServer(('0.0.0.0', 8000), Handler) as httpd:
    print('serving %s on port 8000' % PAY)
    httpd.serve_forever()
