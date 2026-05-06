# -*- coding: utf-8 -*-
"""
命令注入检测分析器
"""

import re
from urllib.parse import parse_qsl, unquote_plus, urlparse
from typing import Dict, Any, List


class CommandInjectionAnalyzer:
    """命令注入检测分析器"""

    # 常见命令注入模式
    PATTERNS = [
        # 基础命令分隔符
        r"[;&|`$]",

        # 命令连接符
        r"(?i)\|\|",
        r"(?i)&&",
        r"(?i);",
        r"(?i)`[^`]*`",
        r"(?i)\$\(.*?\)",

        # 管道符
        r"\|[^|]*\|",

        # 赋值和替换
        r"(?i)\$\{.*?\}",
        r"(?i)\$\w+",

        # 反引号执行
        r"`[^`]+`",

        # 换行执行
        r"\n.*&",

        # 常见Unix命令
        r"(?i)(^|[;&|`$()\s])(cat|ls|pwd|whoami|id|uname|hostname|ifconfig|ipconfig|netstat)(\s|$|[;&|`$()])",
        r"(?i)(^|[;&|`$()\s])(ping|curl|wget|nc|telnet|ssh)(\s|$|[;&|`$()])",
        r"(?i)(^|[;&|`$()\s])(rm|cp|mv|chmod|chown|touch|mkdir)(\s|$|[;&|`$()])",
        r"(?i)(^|[;&|`$()\s])(ps|top|kill|killall)(\s|$|[;&|`$()])",
        r"(?i)(^|[;&|`$()\s])(grep|find|locate)(\s|$|[;&|`$()])",
        r"(?i)(^|[;&|`$()\s])(tail|head|more|less)(\s|$|[;&|`$()])",
        r"(?i)(^|[;&|`$()\s])(sed|awk|cut|sort|uniq)(\s|$|[;&|`$()])",

        # 常见Windows命令
        r"(?i)\b(cmd|cmd\.exe|command)\b",
        r"(?i)\b(powershell|pwsh)\b",
        r"(?i)\b(type|dir|copy|del|move)\b",
        r"(?i)\b(net|netstat|ipconfig)\b",
        r"(?i)\b(tasklist|taskkill)\b",

        # 后台执行
        r"(?i)&",
        r"(?i)nohup",
        r"(?i)screen",
        r"(?i)tmux",

        # 输出重定向
        r"[>]{1,2}",
        r"[<]{1,2}",

        # 反斜杠转义
        r"\\[^\\s]",

        # 十六进制编码的命令
        r"(?i)\\x[0-9a-f]{2}",

        # URL编码的命令字符
        r"(%26|%7c|%3b|%60|%24)",

        # 常见的payload模式
        r"(?i);.*cat\s+/etc/passwd",
        r"(?i);.*ls\s+-la",
        r"(?i);.*whoami",
        r"(?i)`.*whoami.*`",
        r"(?i)\$\(.*cat.*\)",

        # 命令链
        r"(?i)[;&|].*[;&|]",

        # 带参数的命令
        r"(?i)\b(cat|ls|echo)\s+",
        r"(?i)\b(curl|wget)\s+http",

        # 文件操作
        r"(?i)\b(cat|more|less|head|tail)\s+/",
        r"(?i)\b(rm|del)\s+-rf",
    ]

    # 危险关键字
    DANGEROUS_KEYWORDS = [
        'eval', 'exec', 'system', 'passthru', 'shell_exec',
        'popen', 'proc_open', 'pcntl_exec',
    ]

    def __init__(self):
        self.compiled_patterns = [re.compile(p) for p in self.PATTERNS]

    def analyze(self, request_data: Dict[str, Any]) -> Dict[str, Any]:
        """
        分析请求是否包含命令注入

        Args:
            request_data: 请求数据

        Returns:
            检测结果
        """
        detected = False
        matched_patterns = []
        confidence = 0.0
        details = []

        # 检查URL参数值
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

        # 检查Headers (只检查可疑的header，不检查User-Agent等正常header)
        headers = request_data.get('headers', {})
        for header_name, header_value in headers.items():
            # 跳过常见的正常header，减少误报
            skip_headers = ['user-agent', 'accept', 'accept-language', 'accept-encoding',
                          'connection', 'host', 'cache-control', 'sec-ch-ua',
                          'sec-fetch-site', 'sec-fetch-mode', 'sec-fetch-user', 'sec-fetch-dest',
                          'upgrade-insecure-requests', 'cookie']
            if header_name.lower() in skip_headers:
                continue

            matched = self._check_string(str(header_value), f"Header:{header_name}")
            if matched:
                detected = True
                matched_patterns.extend(matched['patterns'])
                confidence = max(confidence, matched['confidence'])
                details.append(f"Header {header_name}检测: {matched['details']}")

        # 检查危险关键字
        if self._check_dangerous_keywords(url + str(body)):
            detected = True
            confidence = max(confidence, 0.6)
            details.append("检测到危险函数调用")

        # 计算严重程度
        severity = self._calculate_severity(confidence, matched_patterns)

        return {
            'detected': detected,
            'confidence': confidence,
            'severity': severity,
            'details': '; '.join(details) if details else 'Potential command injection detected',
            'matched_patterns': matched_patterns
        }

    def _check_url(self, url: str) -> Dict[str, Any]:
        parsed = urlparse(url)
        candidates = []
        if parsed.query:
            for _, value in parse_qsl(parsed.query, keep_blank_values=True):
                candidates.append(unquote_plus(value))
        if parsed.path and any(token in parsed.path for token in [';', '|', '`', '$(', '${']):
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
            'details': f'检测到{len(matches)}个命令注入模式'
        }

    def _check_string(self, text: str, source: str) -> Dict[str, Any]:
        """检查字符串中的命令注入模式"""
        matches = []

        for pattern in self.compiled_patterns:
            if pattern.search(text):
                matches.append(pattern.pattern)

        if not matches:
            return {}

        # 计算置信度
        match_count = len(matches)
        confidence = min(0.4 + (match_count * 0.1), 1.0)

        # 检查高危模式
        if any('|' in m and '|' in m for m in matches):  # 命令链
            confidence = min(confidence + 0.2, 1.0)

        if any('cat /etc/passwd' in m.lower() or 'whoami' in m.lower() for m in matches):
            confidence = min(confidence + 0.2, 1.0)

        return {
            'patterns': matches,
            'confidence': confidence,
            'details': f'检测到{len(matches)}个命令注入模式'
        }

    def _check_dangerous_keywords(self, text: str) -> bool:
        """检查危险关键字"""
        text_lower = text.lower()
        for keyword in self.DANGEROUS_KEYWORDS:
            if keyword in text_lower:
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
