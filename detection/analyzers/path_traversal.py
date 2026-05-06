# -*- coding: utf-8 -*-
"""
路径遍历检测分析器
"""

import re
from typing import Dict, Any, List


class PathTraversalAnalyzer:
    """路径遍历检测分析器"""

    # 常见路径遍历模式
    PATTERNS = [
        # 基础路径遍历
        r"\.\./",
        r"\.\.\\",
        r"%2e%2e/",
        r"%2e%2e\\",
        r"%252e%252e/",

        # 编码变体
        r"%2e%2e%5c",
        r"..%5c",
        r"..%c0%af",
        r"..%c1%9c",

        # 绝对路径
        r"\.\./\.\./\.\.",
        r"\.\.\\\.\.\\\.\.",

        # Windows路径遍历
        r"\.\.[/\\]",
        r"%2e%2e[/\\]",

        # URL编码的斜杠
        r"%2f",
        r"%5c",

        # 双重编码
        r"%252f",
        r"%255c",

        # Unicode编码
        r"%c0%ae%c0%ae",
        r"%u002e%u002e",

        # 文件包含模式
        r"(?i)file://",
        r"(?i)php://input",
        r"(?i)data://",
        r"(?i)zip://",
        r"(?i)expect://",

        # 敏感文件路径
        r"(?i)/etc/passwd",
        r"(?i)/etc/shadow",
        r"(?i)/etc/hosts",
        r"(?i)/windows/system32",
        r"(?i)c:\\windows",
        r"(?i)/proc/",
        r"(?i)/var/log/",

        # 配置文件
        r"(?i)\.htaccess",
        r"(?i)web\.config",
        r"(?i)config\.php",
        r"(?i)wp-config\.php",

        # LFI模式
        r"(?i)php://filter",

        # 常见系统路径
        r"(?i)(/usr|/var|/etc|/home|/root|/tmp)",
    ]

    # 敏感文件扩展名
    SENSITIVE_EXTENSIONS = [
        '.php', '.php5', '.php7', '.phtml', '.inc',
        '.asp', '.aspx', '.jsp', '.jsa',
        '.conf', '.config', '.ini', '.cfg',
        '.bak', '.backup', '.old', '.swp',
        '.sql', '.db', '.sqlite',
        '.env', '.key', '.pem', '.crt',
    ]

    def __init__(self):
        self.compiled_patterns = [re.compile(p, re.IGNORECASE) for p in self.PATTERNS]

    def analyze(self, request_data: Dict[str, Any]) -> Dict[str, Any]:
        """
        分析请求是否包含路径遍历攻击

        Args:
            request_data: 请求数据

        Returns:
            检测结果
        """
        detected = False
        matched_patterns = []
        confidence = 0.0
        details = []

        # 检查URL
        url = request_data.get('url', '')
        matched = self._check_string(url, "URL")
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

        # 检查Headers
        headers = request_data.get('headers', {})
        for header_name, header_value in headers.items():
            if header_name.lower() in ['cookie', 'referer']:
                matched = self._check_string(str(header_value), f"Header:{header_name}")
                if matched:
                    detected = True
                    matched_patterns.extend(matched['patterns'])
                    confidence = max(confidence, matched['confidence'])
                    details.append(f"Header {header_name}检测: {matched['details']}")

        # 检查敏感文件
        if self._check_sensitive_files(url):
            detected = True
            confidence = max(confidence, 0.6)
            details.append("检测到敏感文件访问")

        # 计算严重程度
        severity = self._calculate_severity(confidence, matched_patterns)

        return {
            'detected': detected,
            'confidence': confidence,
            'severity': severity,
            'details': '; '.join(details) if details else 'Potential path traversal detected',
            'matched_patterns': matched_patterns
        }

    def _check_string(self, text: str, source: str) -> Dict[str, Any]:
        """检查字符串中的路径遍历模式"""
        matches = []

        for pattern in self.compiled_patterns:
            if pattern.search(text):
                matches.append(pattern.pattern)

        if not matches:
            return {}

        # 计算置信度
        match_count = len(matches)
        confidence = min(0.4 + (match_count * 0.15), 1.0)

        # 检查是否包含敏感文件路径
        if any('passwd' in m.lower() or 'shadow' in m.lower() or 'config' in m.lower() for m in matches):
            confidence = min(confidence + 0.2, 1.0)

        return {
            'patterns': matches,
            'confidence': confidence,
            'details': f'检测到{len(matches)}个路径遍历模式'
        }

    def _check_sensitive_files(self, url: str) -> bool:
        """检查是否尝试访问敏感文件"""
        url_lower = url.lower()

        for ext in self.SENSITIVE_EXTENSIONS:
            if ext in url_lower:
                return True

        return False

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
