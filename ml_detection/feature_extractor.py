# -*- coding: utf-8 -*-
"""
特征提取模块 - 将HTTP请求转换为机器学习可用的特征向量
"""

import re
from typing import Dict, Any, List
from urllib.parse import urlparse, parse_qs
from collections import Counter
import hashlib


class FeatureExtractor:
    """特征提取器"""

    def __init__(self):
        # SQL注入关键词
        self.sql_keywords = [
            'union', 'select', 'insert', 'update', 'delete', 'drop',
            'exec', 'execute', 'script', 'declare', 'cast', 'convert'
        ]

        # XSS关键词
        self.xss_keywords = [
            'script', 'javascript:', 'onerror=', 'onload=', 'alert(',
            'document.cookie', 'eval(', 'fromCharCode', 'img src'
        ]

        # 路径遍历关键词
        self.path_traversal_keywords = [
            '../', '..\\', '%2e%2e', '%252e', 'etc/passwd',
            'windows/system32', 'boot.ini'
        ]

        # 命令注入关键词
        self.command_keywords = [
            ';', '|', '&', '`', '$(', '${', 'nc ', 'netcat',
            'wget', 'curl', 'bash ', 'sh ', 'powershell'
        ]

        # 可疑文件扩展名
        self.suspicious_extensions = [
            '.php', '.asp', '.aspx', '.jsp', '.exe', '.bat', '.sh',
            '.dll', '.so', '.cmd', '.vbs'
        ]

    def extract_features(self, request_data: Dict[str, Any]) -> Dict[str, Any]:
        """
        从请求数据中提取特征

        Args:
            request_data: 请求数据

        Returns:
            特征字典
        """
        features = {}

        url = request_data.get('url', '')
        method = request_data.get('method', '')
        headers = request_data.get('headers', {})
        body = request_data.get('body', '')
        query = request_data.get('query', '')

        # ========== URL相关特征 ==========
        parsed_url = urlparse(url)
        features['url_length'] = len(url)
        features['path_length'] = len(parsed_url.path)
        features['query_length'] = len(query)

        # 提取路径段
        path_segments = parsed_url.path.strip('/').split('/')
        features['path_segment_count'] = len(path_segments)
        features['max_segment_length'] = max([len(s) for s in path_segments]) if path_segments else 0

        # URL编码比例
        encoded_chars = len(re.findall(r'%[0-9A-Fa-f]{2}', url))
        features['url_encoding_ratio'] = encoded_chars / len(url) if len(url) > 0 else 0

        # 特殊字符统计
        features['special_char_count'] = len(re.findall(r'[<>"\'&;|`$\{\}]', url + body))
        features['dot_count'] = url.count('.')
        features['slash_count'] = url.count('/')
        features['underscore_count'] = url.count('_')
        features['dash_count'] = url.count('-')

        # ========== 参数相关特征 ==========
        params = parse_qs(query)
        features['param_count'] = len(params)

        # 参数值长度统计
        param_values = []
        for values in params.values():
            param_values.extend(values)
        features['avg_param_length'] = sum(len(v) for v in param_values) / len(param_values) if param_values else 0
        features['max_param_length'] = max([len(v) for v in param_values]) if param_values else 0

        # ========== Body相关特征 ==========
        if body:
            features['body_length'] = len(body)
            features['body_line_count'] = body.count('\n') + 1
            features['body_space_count'] = body.count(' ')

            # JSON检测
            features['is_json'] = 1 if body.strip().startswith('{') and body.strip().endswith('}') else 0
        else:
            features['body_length'] = 0
            features['body_line_count'] = 0
            features['body_space_count'] = 0
            features['is_json'] = 0

        # ========== Header相关特征 ==========
        features['header_count'] = len(headers)
        features['user_agent_length'] = len(headers.get('User-Agent', ''))
        features['referer_length'] = len(headers.get('Referer', ''))
        features['cookie_length'] = len(headers.get('Cookie', ''))

        # 可疑Header检测
        features['has_x_forwarded_for'] = 1 if 'X-Forwarded-For' in headers else 0
        features['has_x_real_ip'] = 1 if 'X-Real-IP' in headers else 0
        features['has_custom_header'] = self._has_suspicious_header(headers)

        # ========== 方法特征 ==========
        features['method_get'] = 1 if method == 'GET' else 0
        features['method_post'] = 1 if method == 'POST' else 0
        features['method_put'] = 1 if method == 'PUT' else 0
        features['method_delete'] = 1 if method == 'DELETE' else 0
        features['method_other'] = 1 if method not in ['GET', 'POST', 'PUT', 'DELETE'] else 0

        # ========== 攻击模式特征 ==========
        content = url.lower() + ' ' + body.lower()

        features['sql_keyword_count'] = sum(1 for kw in self.sql_keywords if kw in content)
        features['xss_keyword_count'] = sum(1 for kw in self.xss_keywords if kw in content)
        features['path_traversal_count'] = sum(1 for kw in self.path_traversal_keywords if kw in content)
        features['command_keyword_count'] = sum(1 for kw in self.command_keywords if kw in content)

        # 引号特征
        features['single_quote_count'] = (url + body).count("'")
        features['double_quote_count'] = (url + body).count('"')
        features['backtick_count'] = (url + body).count('`')

        # 括号特征
        features['parentheses_count'] = (url + body).count('(')
        features['bracket_count'] = (url + body).count('[')

        # ========== 文本统计特征 ==========
        full_content = url + body
        features['content_entropy'] = self._calculate_entropy(full_content)
        features['unique_char_ratio'] = len(set(full_content)) / len(full_content) if full_content else 0

        # ========== 可疑文件扩展名 ==========
        features['has_suspicious_extension'] = 1 if any(ext in url.lower() for ext in self.suspicious_extensions) else 0

        # ========== 编码检测 ==========
        features['has_base64'] = 1 if self._detect_base64(url + body) else 0
        features['has_hex_encoding'] = 1 if re.search(r'\\x[0-9a-fA-F]{2}', url + body) else 0

        # ========== 路径特征 ==========
        features['path_depth'] = parsed_url.path.count('/')
        features['has_traversal'] = 1 if '../' in url or '..\\' in url or '%2e' in url.lower() else 0

        return features

    def extract_feature_vector(self, request_data: Dict[str, Any]) -> List[float]:
        """
        提取特征向量（用于ML模型输入）

        Args:
            request_data: 请求数据

        Returns:
            特征向量
        """
        features = self.extract_features(request_data)
        return list(features.values())

    def get_feature_names(self) -> List[str]:
        """获取所有特征名称"""
        return list(self.extract_features({
            'method': 'GET',
            'url': 'http://example.com/',
            'headers': {},
            'body': '',
            'query': ''
        }).keys())

    def _calculate_entropy(self, text: str) -> float:
        """计算文本熵（用于检测随机/加密内容）"""
        if not text:
            return 0.0

        from collections import Counter
        import math

        counter = Counter(text)
        total = len(text)

        entropy = 0.0
        for count in counter.values():
            p = count / total
            if p > 0:
                entropy -= p * math.log2(p)

        return entropy

    def _detect_base64(self, text: str) -> bool:
        """检测是否包含Base64编码内容"""
        # Base64字符集: A-Z, a-z, 0-9, +, /, =
        base64_pattern = re.compile(r'[A-Za-z0-9+/]{20,}={0,2}')

        if not text:
            return False

        matches = base64_pattern.findall(text)
        if not matches:
            return False

        # 检查长度是否是4的倍数（Base64特征）
        for match in matches:
            if len(match) % 4 == 0:
                return True

        return False

    def _has_suspicious_header(self, headers: Dict[str, str]) -> int:
        """检测可疑的Header"""
        suspicious_patterns = [
            r'union\s+select',
            r'script\s*:',
            r'<\s*script',
            r'eval\s*\(',
            r'document\.cookie',
            r'\$\{.*\}',
            r'command\s*:',
        ]

        for header_name, header_value in headers.items():
            for pattern in suspicious_patterns:
                if re.search(pattern, header_value, re.IGNORECASE):
                    return 1

        return 0

    def generate_dataset_row(self, request_data: Dict[str, Any], label: int = 0) -> Dict[str, Any]:
        """
        生成数据集行（用于训练数据收集）

        Args:
            request_data: 请求数据
            label: 标签 (0=正常, 1=攻击)

        Returns:
            包含特征和标签的数据行
        """
        features = self.extract_features(request_data)
        features['label'] = label
        return features
