# -*- coding: utf-8 -*-
"""
SQL注入检测分析器
"""

import re
from urllib.parse import parse_qsl, unquote_plus, urlparse
from typing import Dict, Any, List


class SqlInjectionAnalyzer:
    """SQL注入检测分析器"""

    # 常见SQL注入模式
    PATTERNS = [
        # 基础SQL注入
        r"(?i)\b(union\s+(all\s+)?select|select\s+.*\s+from)\b",
        r"(?i)\b(insert\s+into|update\s+.*\s+set|delete\s+from)\b",
        r"(?i)\b(drop\s+(table|database)|truncate\s+table)\b",
        r"(?i)\b(exec\s*\(|execute\s*\()\b",
        r"(?i)\b(sp_executesql|xp_cmdshell|sp_oacreate)\b",

        # 注释绕过
        r"(?i)(--|#|\/\*|\*\/)",

        # 条件注入
        r"(?i)(\bAND\b|\bOR\b)\s*\d+\s*=\s*\d+",
        r"(?i)(\bAND\b|\bOR\b)\s*['\"]\w+['\"]\s*=\s*['\"]\w+['\"]",
        r"(?i)['\"]\s*(\bAND\b|\bOR\b)\s*['\"]?\w+['\"]?\s*=\s*['\"]?\w+['\"]?",

        # 堆叠查询
        r"(?i);\s*(select|insert|update|delete|drop|alter)\b",

        # 基于时间的盲注
        r"(?i)(waitfor\s+delay|sleep\s*\(|benchmark\s*\()",

        # 编码绕过
        r"(?i)(char\s*\(|ascii\s*\(|hex\s*\()",

        # 错误注入
        r"(?i)(convert\s*\(|cast\s*\()",

        # MySQL特定
        r"(?i)(group_concat\(|concat_ws\s*\(|information_schema)",

        # 空白字符绕过
        r"(?i)(\s|%09|%0a|%0b|%0c|%0d|%20|%a0)\s*(union|select|insert|update|delete|drop)",

        # 二次编码
        r"(?i)(%25|%%)\w+\s*(union|select|insert|update|delete|drop)",

        # order by注入
        r"(?i)order\s+by\s+\d+",
    ]

    # URL编码模式
    URL_ENCODED_PATTERNS = [
        r"%27",  # 单引号
        r"%22",  # 双引号
        r"%20",  # 空格
        r"%23",  # #
        r"%2D",  # -
        r"%3B",  # ;
    ]

    def __init__(self):
        self.compiled_patterns = [re.compile(p) for p in self.PATTERNS]
        self.compiled_url_patterns = [re.compile(p, re.IGNORECASE) for p in self.URL_ENCODED_PATTERNS]

    def analyze(self, request_data: Dict[str, Any]) -> Dict[str, Any]:
        """
        分析请求是否包含SQL注入

        Args:
            request_data: 请求数据

        Returns:
            检测结果
        """
        detected = False
        matched_patterns = []
        confidence = 0.0
        details = []

        # 检查URL参数
        url = request_data.get('url', '')
        matched = self._check_url(url)
        if matched:
            detected = True
            matched_patterns.extend(matched['patterns'])
            confidence = max(confidence, matched['confidence'])
            details.append(f"URL检测: {matched['details']}")

        # 检查请求体
        body = request_data.get('body', '')
        matched = self._check_string(str(body), "Body")
        if matched:
            detected = True
            matched_patterns.extend(matched['patterns'])
            confidence = max(confidence, matched['confidence'])
            details.append(f"Body检测: {matched['details']}")

        # 检查Headers (只检查可疑的header，不检查常见的正常header)
        headers = request_data.get('headers', {})
        for header_name, header_value in headers.items():
            # 跳过常见的正常header，减少误报
            skip_headers = ['user-agent', 'accept', 'accept-language', 'accept-encoding',
                          'connection', 'host', 'cache-control', 'sec-ch-ua',
                          'sec-fetch-site', 'sec-fetch-mode', 'sec-fetch-user', 'sec-fetch-dest',
                          'upgrade-insecure-requests', 'content-type', 'content-length', 'cookie']
            if header_name.lower() in skip_headers:
                continue

            matched = self._check_string(str(header_value), f"Header:{header_name}")
            if matched:
                detected = True
                matched_patterns.extend(matched['patterns'])
                confidence = max(confidence, matched['confidence'])
                details.append(f"Header {header_name}检测: {matched['details']}")

        # 检查Cookies
        cookies = headers.get('Cookie', '')
        if cookies:
            matched = self._check_string(str(cookies), "Cookie")
            if matched:
                detected = True
                matched_patterns.extend(matched['patterns'])
                confidence = max(confidence, matched['confidence'])
                details.append(f"Cookie检测: {matched['details']}")

        # 计算严重程度
        severity = self._calculate_severity(confidence, matched_patterns)

        return {
            'detected': detected,
            'confidence': confidence,
            'severity': severity,
            'details': '; '.join(details) if details else 'Potential SQL injection detected',
            'matched_patterns': matched_patterns
        }

    def _check_url(self, url: str) -> Dict[str, Any]:
        parsed = urlparse(url)
        candidates = []
        if parsed.query:
            candidates.append(unquote_plus(parsed.query))
            for _, value in parse_qsl(parsed.query, keep_blank_values=True):
                candidates.append(unquote_plus(value))
        if parsed.path:
            candidates.append(unquote_plus(parsed.path))

        matches = []
        confidence = 0.0
        for candidate in candidates:
            matched = self._check_string(candidate, "URL")
            if matched:
                matches.extend(matched['patterns'])
                confidence = max(confidence, matched['confidence'])

        if not matches:
            return {}

        return {
            'patterns': matches,
            'confidence': confidence,
            'details': f'检测到{len(matches)}个SQL注入模式'
        }

    def _check_string(self, text: str, source: str) -> Dict[str, Any]:
        """检查字符串中的SQL注入模式"""
        matches = []

        for pattern in self.compiled_patterns:
            if pattern.search(text):
                matches.append(pattern.pattern)

        if not matches:
            return {}

        # 计算置信度
        match_count = len(matches)
        confidence = min(0.5 + (match_count * 0.15), 1.0)

        # 检查URL编码
        for pattern in self.compiled_url_patterns:
            if pattern.search(text):
                matches.append(pattern.pattern)
                confidence = min(confidence + 0.1, 1.0)

        return {
            'patterns': matches,
            'confidence': confidence,
            'details': f'检测到{len(matches)}个SQL注入模式'
        }

    def _calculate_severity(self, confidence: float, patterns: List[str]) -> str:
        """根据置信度和模式计算严重程度"""
        if confidence >= 0.8:
            return 'critical'
        elif confidence >= 0.6:
            return 'high'
        elif confidence >= 0.4:
            return 'medium'
        else:
            return 'low'
