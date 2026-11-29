#!/usr/bin/env python3
"""Dev-only static server for the Phase-2 design prototypes.
NOT part of the production app — serves docs/ui-ux-redesign/concepts/ only.

Launch:   python3 docs/ui-ux-redesign/concepts/serve.py   (defaults to port 8900)
Then open:
  Review UI :  http://127.0.0.1:8900/review/
  Concept A :  http://127.0.0.1:8900/prototype/?concept=a#/overview
  Concept B :  http://127.0.0.1:8900/prototype/?concept=b#/overview
  Concept C :  http://127.0.0.1:8900/prototype/?concept=c#/overview
"""
import http.server, socketserver, os, sys

PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 8900
ROOT = os.path.dirname(os.path.abspath(__file__))

class H(http.server.SimpleHTTPRequestHandler):
    def __init__(self, *a, **k):
        super().__init__(*a, directory=ROOT, **k)
    def end_headers(self):
        self.send_header("Cache-Control", "no-store")
        super().end_headers()
    def log_message(self, *a):
        pass

if __name__ == "__main__":
    socketserver.TCPServer.allow_reuse_address = True
    with socketserver.TCPServer(("127.0.0.1", PORT), H) as httpd:
        print(f"Prototypes at http://127.0.0.1:{PORT}/review/  (root: {ROOT})")
        httpd.serve_forever()
