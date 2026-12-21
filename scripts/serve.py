#!/usr/bin/env python3
"""
密匣本地开发与测试静态服务器（仅绑定 127.0.0.1，避免暴露到局域网）
访问：
  主应用：http://localhost:8765/web/
  加密自检：http://localhost:8765/tests/test_crypto.html
"""
import http.server
import os
import sys

PORT = int(sys.argv[1]) if len(sys.argv) > 1 else 8765
ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..'))


class SafeStaticHandler(http.server.SimpleHTTPRequestHandler):
    def __init__(self, *args, **kwargs):
        super().__init__(*args, directory=ROOT, **kwargs)

    def end_headers(self):
        self.send_header('Cache-Control', 'no-store')
        self.send_header('X-Content-Type-Options', 'nosniff')
        self.send_header('X-Frame-Options', 'DENY')
        super().end_headers()


if __name__ == '__main__':
    with http.server.ThreadingHTTPServer(('127.0.0.1', PORT), SafeStaticHandler) as httpd:
        print(f"VaultBox 本地测试服务已启动：")
        print(f"  主应用：  http://localhost:{PORT}/web/")
        print(f"  加密测试：http://localhost:{PORT}/tests/test_crypto.html")
        print("按 Ctrl+C 停止。")
        try:
            httpd.serve_forever()
        except KeyboardInterrupt:
            print("\n已停止服务。")
