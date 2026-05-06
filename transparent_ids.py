# -*- coding: utf-8 -*-
"""
透明IDS - HTTP流量检测代理

作为入侵检测代理，对HTTP访问流量进行采集、检测和转发
"""

import sys
import os
import socket
import threading
import time
import json
from http.server import HTTPServer, BaseHTTPRequestHandler
from socketserver import ThreadingMixIn
from urllib.parse import urlparse
import requests

# 添加项目路径
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from detection.engine import DetectionEngine
from ip_blocker import IPBlocker
from database.db_manager import DatabaseManager
from config import IP_BLOCKER, DETECTION, PROXY_CONFIG
import logging


def load_runtime_config(section=None):
    """读取 Web 设置保存的运行时配置"""
    config_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'ids_config.json')
    try:
        with open(config_path, 'r', encoding='utf-8') as f:
            data = json.load(f)
            return data.get(section, {}) if section else data
    except Exception:
        return {}

# 配置日志（简化，只输出到控制台）
logging.basicConfig(
    level=logging.INFO,  # 记录INFO及以上级别
    format='%(asctime)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

# 全局IDS实例
_ids_instance = None


class ThreadedHTTPServer(ThreadingMixIn, HTTPServer):
    """支持多线程的HTTP服务器"""
    daemon_threads = True
    timeout = 10  # 减少超时时间

    # 强制关闭连接，避免keep-alive堆积
    def handle_error(self, request, client_address):
        super().handle_error(request, client_address)
        self.close_request = True  # 确保连接关闭


def get_ids_instance():
    """获取IDS实例"""
    return _ids_instance


class IDSRequestHandler(BaseHTTPRequestHandler):
    """IDS请求处理器"""

    # 禁用keep-alive，强制关闭连接
    protocol_version = "HTTP/1.0"

    def __init__(self, *args, **kwargs):
        # 获取全局IDS实例
        self.ids = get_ids_instance()
        super().__init__(*args, **kwargs)

    def log_message(self, format, *args):
        logger.info(f"{self.client_address[0]} - {format % args}")

    def do_GET(self):
        self._handle_request()

    def do_POST(self):
        self._handle_request()

    def do_PUT(self):
        self._handle_request()

    def do_DELETE(self):
        self._handle_request()

    def do_PATCH(self):
        self._handle_request()

    def do_HEAD(self):
        self._handle_request()

    def do_OPTIONS(self):
        self._handle_request()

    # 确保请求结束后关闭连接
    def finish(self):
        try:
            super().finish()
        except:
            pass
        finally:
            try:
                if hasattr(self, 'connection') and self.connection:
                    self.connection.close()
            except:
                pass

    def _handle_request(self):
        """处理请求"""
        try:
            client_ip = self.client_address[0]
            print(f"[DEBUG] Request received from {client_ip}: {self.command} {self.path}")

            detection_config = load_runtime_config('detection')
            confidence_threshold = detection_config.get('confidence_threshold', DETECTION['confidence_threshold'])

            # 检查IP是否已被封禁（数据库持久化封禁优先）
            if self.ids.ip_blocker.should_block(client_ip):
                self._send_block_response(client_ip, "IP已被封禁")
                return

            # 检查IP是否达到当前进程内的攻击计数阈值
            if client_ip in self.ids.ip_blocker.attack_counts:
                blocked_count = self.ids.ip_blocker.attack_counts[client_ip]
                if blocked_count >= self.ids.ip_blocker.threshold:
                    self._send_block_response(client_ip, "IP已被封禁")
                    return

            # 构造请求数据
            content_length = int(self.headers.get('Content-Length', 0))
            body = None
            if content_length > 0:
                try:
                    body = self.rfile.read(content_length).decode('utf-8', errors='ignore')
                except:
                    body = ''

            request_data = {
                'client_ip': client_ip,
                'method': self.command,
                'url': f'http://{self.headers.get("Host", "")}{self.path}',
                'path': self.path,
                'headers': dict(self.headers),
                'body': body or '',
                'query': urlparse(self.path).query,
                'host': self.headers.get("Host", "")
            }

            logger.info(f"[IDS] Request: {request_data['method']} {request_data['url']}")
            logger.info(f"[IDS] Path: {request_data['path']}")
            logger.info(f"[IDS] Query: {request_data['query']}")

            # 执行攻击检测
            alerts = self.ids.detection_engine.analyze_request(request_data)

            # 处理检测到的攻击
            for alert in alerts:
                logger.warning(f"[ALERT] {alert['attack_type']} from {client_ip}, confidence: {alert['confidence']:.2f}, severity: {alert['severity']}")

                # 只在高置信度时才保存到数据库
                if alert.get('confidence', 0) >= confidence_threshold:
                    try:
                        alert['request_headers'] = request_data['headers']
                        alert['request_body'] = request_data['body']
                        alert['request_url'] = request_data['url']
                        alert['request_method'] = request_data['method']
                        alert['target_ip'] = self.ids.backend_host
                    except Exception as e:
                        logger.error(f"Failed to prepare alert: {e}")

            # 转发请求到后端服务器并获取响应
            response_data = self._forward_request(request_data)

            # 保存警报到数据库（包含响应数据）
            if alerts and response_data:
                for alert in alerts:
                    if alert.get('confidence', 0) >= confidence_threshold:
                        try:
                            alert['response_status'] = response_data.get('status_code')
                            alert['response_headers'] = json.dumps(response_data.get('headers', {}))
                            alert['response_body'] = response_data.get('body', '')[:10000]  # 限制响应体大小
                            blocked = self.ids.ip_blocker.record_attack(client_ip, alert['attack_type'])
                            alert['blocked'] = blocked
                            self.ids.db_manager.insert_alert(alert)
                            if blocked:
                                logger.warning(f"[IDS] IP blocked: {client_ip}")
                        except Exception as e:
                            logger.error(f"Failed to save alert: {e}")

        except Exception as e:
            logger.error(f"Error processing request: {e}")
            self._send_error_response()
        finally:
            # 确保连接关闭
            try:
                if hasattr(self, 'connection') and self.connection:
                    self.connection.close()
            except:
                pass

    def _forward_request(self, request_data):
        """转发请求到后端服务器并返回响应数据"""
        backend_url = None
        response_data = None
        try:
            # 构造后端URL
            backend_url = f"http://{self.ids.backend_host}:{self.ids.backend_port}{request_data['path']}"
            if request_data['query']:
                backend_url += f"?{request_data['query']}"

            # 转发请求（每次独立请求，不连接池）
            headers = {k: v for k, v in request_data.get('headers', {}).items()
                      if k.lower() not in ['host', 'content-length', 'content-encoding', 'transfer-encoding', 'connection']}

            # 添加原始IP头
            headers['X-Forwarded-For'] = self.client_address[0]
            headers['X-Real-IP'] = self.client_address[0]
            headers['X-IDS-Checked'] = 'true'

            # 处理cookies（快速解析）
            cookies_dict = {}
            cookie_header = self.headers.get('Cookie', '')
            if cookie_header:
                # 简化的cookie解析
                for item in cookie_header.split(';'):
                    item = item.strip()
                    if '=' in item:
                        idx = item.index('=')
                        cookies_dict[item[:idx]] = item[idx+1:]

            try:
                response = self.ids.http_session.request(
                    method=request_data['method'],
                    url=backend_url,
                    headers=headers,
                    data=request_data['body'].encode('utf-8') if request_data['body'] else None,
                    cookies=cookies_dict if cookies_dict else None,
                    allow_redirects=False,
                    timeout=5,
                    verify=False,
                    stream=False
                )

                # 保存响应数据
                response_data = {
                    'status_code': response.status_code,
                    'headers': dict(response.headers),
                    'body': response.text[:10000] if response.text else ''  # 限制大小
                }

                # 转发响应
                self._send_response(response)

            except requests.exceptions.Timeout:
                logger.error(f"Backend timeout: {backend_url}")
                response_data = {'status_code': 504, 'headers': {}, 'body': 'Backend timeout'}
                self._send_error_response(504)

            except requests.exceptions.ConnectionError as e:
                logger.error(f"Cannot connect to backend: {backend_url}")
                response_data = {'status_code': 502, 'headers': {}, 'body': 'Cannot connect to backend'}
                self._send_error_response(502)

        except Exception as e:
            logger.error(f"Forward error: {e}")
            response_data = {'status_code': 500, 'headers': {}, 'body': 'Internal server error'}
            self._send_error_response()
        finally:
            # 确保关闭所有连接
            try:
                if hasattr(self, 'connection') and self.connection:
                    self.connection.close()
            except:
                pass

        return response_data

    def _send_response(self, response):
        """发送响应到客户端"""
        # 设置状态码
        self.send_response(response.status_code)

        # 转发响应头
        excluded_headers = ['content-encoding', 'content-length', 'transfer-encoding', 'connection', 'keep-alive']
        for name, value in response.headers.items():
            if name.lower() not in excluded_headers:
                self.send_header(name, value)

        # 发送响应体
        self.end_headers()
        self.wfile.write(response.content)

    def _send_block_response(self, client_ip, reason):
        """发送封禁响应"""
        html = f"""
        <!DOCTYPE html>
        <html lang="zh-CN">
        <head>
            <meta charset="UTF-8">
            <title>访问被拒绝</title>
            <style>
                body {{
                    font-family: Arial, sans-serif;
                    display: flex;
                    justify-content: center;
                    align-items: center;
                    height: 100vh;
                    margin: 0;
                    background: #f5f5f5;
                }}
                .container {{
                    text-align: center;
                    background: white;
                    padding: 40px;
                    border-radius: 10px;
                    box-shadow: 0 2px 10px rgba(0,0,0,0.1);
                }}
                h1 {{ color: #d32f2f; margin-bottom: 20px; }}
                p {{ color: #666; line-height: 1.6; }}
                .icon {{ font-size: 60px; margin-bottom: 20px; }}
            </style>
        </head>
        <body>
            <div class="container">
                <div class="icon">🚫</div>
                <h1>访问被拒绝</h1>
                <p><strong>原因:</strong> {reason}</p>
                <p><strong>IP地址:</strong> {client_ip}</p>
                <p>如果您认为这是一个错误，请联系网站管理员。</p>
            </div>
        </body>
        </html>
        """
        self.send_response(403)
        self.send_header('Content-Type', 'text/html; charset=utf-8')
        self.send_header('Content-Length', str(len(html.encode('utf-8'))))
        self.end_headers()
        self.wfile.write(html.encode('utf-8'))

    def _send_error_response(self, code=500):
        """发送错误响应"""
        html = f"""
        <!DOCTYPE html>
        <html lang="zh-CN">
        <head>
            <meta charset="UTF-8">
            <title>错误</title>
            <style>
                body {{
                    font-family: Arial, sans-serif;
                    display: flex;
                    justify-content: center;
                    align-items: center;
                    height: 100vh;
                    margin: 0;
                    background: #f5f5f5;
                }}
                .container {{
                    text-align: center;
                    background: white;
                    padding: 40px;
                    border-radius: 10px;
                }}
                h1 {{ color: #f44336; }}
            </style>
        </head>
        <body>
            <div class="container">
                <h1>服务器错误</h1>
                <p>错误代码: {code}</p>
                <p>请稍后重试或联系管理员。</p>
            </div>
        </body>
        </html>
        """
        self.send_response(code)
        self.send_header('Content-Type', 'text/html; charset=utf-8')
        self.send_header('Content-Length', str(len(html.encode('utf-8'))))
        self.end_headers()
        self.wfile.write(html.encode('utf-8'))

    def log_message(self, format, *args):
        """自定义日志格式"""
        logger.info(f"{self.client_address[0]} - {format % args}")


class TransparentIDS:
    """透明IDS检测代理"""

    def __init__(self, listen_host='0.0.0.0', listen_port=80, backend_host='127.0.0.1', backend_port=8080):
        self.listen_host = listen_host
        self.listen_port = listen_port
        self.backend_host = backend_host
        self.backend_port = backend_port
        self.http_session = requests.Session()
        adapter = requests.adapters.HTTPAdapter(pool_connections=20, pool_maxsize=100)
        self.http_session.mount('http://', adapter)
        self.http_session.mount('https://', adapter)

        # 初始化组件
        try:
            self.db_manager = DatabaseManager()
            self.detection_engine = DetectionEngine(self.db_manager)
            self.ip_blocker = IPBlocker(self.db_manager)

            logger.info(f"[IDS] Transparent IDS initialized")
            logger.info(f"[IDS] Listen: {listen_host}:{listen_port}")
            logger.info(f"[IDS] Backend: {backend_host}:{backend_port}")
        except Exception as e:
            logger.error(f"[IDS] Failed to initialize IDS components: {e}")
            import traceback
            traceback.print_exc()
            raise

    def start(self):
        """启动IDS检测代理"""
        # 设置全局IDS实例
        global _ids_instance
        _ids_instance = self

        # 创建ThreadedHTTPServer（支持多线程）
        try:
            server = ThreadedHTTPServer((self.listen_host, self.listen_port), IDSRequestHandler)
            server.allow_reuse_address = True
        except OSError as e:
            logger.error(f"[IDS] Failed to create server on {self.listen_host}:{self.listen_port}: {e}")
            raise

        logger.info(f"[IDS] Starting transparent IDS on {self.listen_host}:{self.listen_port}")
        logger.info(f"[IDS] Backend server: {self.backend_host}:{self.backend_port}")
        logger.info("[IDS] Multi-threaded mode enabled")

        try:
            server.serve_forever()
        except KeyboardInterrupt:
            logger.info("[IDS] Server stopped")
        except Exception as e:
            logger.error(f"[IDS] Server error: {e}")
            import traceback
            traceback.print_exc()
            raise


def check_port_available(port):
    """检查端口是否可用"""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(('0.0.0.0', port))
            return True
    except OSError:
        return False


def parse_backend_url(url):
    parsed = urlparse(url)
    return parsed.hostname or '127.0.0.1', parsed.port or 80


def main():
    """主函数"""
    import argparse

    backend_host, backend_port = parse_backend_url(PROXY_CONFIG.get('backend_url', 'http://127.0.0.1:8081'))

    parser = argparse.ArgumentParser(description='透明IDS - HTTP流量检测代理')
    parser.add_argument('--listen', '-l', default=PROXY_CONFIG.get('listen_host', '0.0.0.0'), help='监听地址')
    parser.add_argument('--port', '-p', type=int, default=PROXY_CONFIG.get('listen_port', 80), help='监听端口')
    parser.add_argument('--backend-host', '-bh', default=backend_host, help='后端服务器地址')
    parser.add_argument('--backend-port', '-bp', type=int, default=backend_port, help='后端服务器端口')

    args = parser.parse_args()

    print("=" * 60)
    print("           透明IDS - HTTP流量检测代理")
    print("=" * 60)
    print()

    # 检查端口是否可用
    if not check_port_available(args.port):
        print(f"[ERROR] Port {args.port} is already in use!")
        print(f"Please stop the service using port {args.port} or use a different port.")
        sys.exit(1)

    print(f"[INFO] Listen: {args.listen}:{args.port}")
    print(f"[INFO] Backend: {args.backend_host}:{args.backend_port}")
    print()
    print("IDS will inspect and forward HTTP traffic.")
    print("Press Ctrl+C to stop")
    print("-" * 60)
    print()

    try:
        # 创建并启动IDS检测代理
        global _ids_instance
        ids = TransparentIDS(
            listen_host=args.listen,
            listen_port=args.port,
            backend_host=args.backend_host,
            backend_port=args.backend_port
        )
        _ids_instance = ids
        ids.start()
    except Exception as e:
        logger.error(f"[IDS] Failed to start IDS: {e}")
        import traceback
        traceback.print_exc()
        sys.exit(1)


if __name__ == '__main__':
    main()
