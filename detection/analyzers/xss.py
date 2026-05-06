# -*- coding: utf-8 -*-
"""
XSS（跨站脚本）检测分析器
"""

import re
from typing import Dict, Any, List


class XssAnalyzer:
    """XSS检测分析器"""

    # 常见XSS模式
    PATTERNS = [
        # Script标签
        r"(?i)<script[^>]*>.*?</script>",
        r"(?i)<script[^>]*>",

        # 事件处理器
        r"(?i)on\w+\s*=\s*['\"]",
        r"(?i)onload\s*=",
        r"(?i)onerror\s*=",
        r"(?i)onclick\s*=",
        r"(?i)onmouseover\s*=",
        r"(?i)onfocus\s*=",
        r"(?i)onblur\s*=",

        # JavaScript伪协议
        r"(?i)javascript:\s*",
        r"(?i)vbscript:\s*",

        # eval和危险函数
        r"(?i)(eval\s*\(|document\.cookie|document\.location)",
        r"(?i)(window\.location|window\.open|document\.write)",

        # iframe标签
        r"(?i)<iframe[^>]*>",

        # object/embed
        r"(?i)<object[^>]*>.*?</object>",
        r"(?i)<embed[^>]*>",

        # SVG中的XSS
        r"(?i)<svg[^>]*>.*?</svg>",
        r"(?i)<svg[^>]*>",

        # HTML注释
        r"(?i)<!--.*-->",
        r"(?i)<!\-\-.*\-\->",

        # 样式中的expression
        r"(?i)expression\s*\(",

        # 链接中的javascript
        r"(?i)<a[^>]*href\s*=\s*['\"]javascript:",

        # image标签onerror
        r"(?i)<img[^>]*onerror\s*=",

        # data URI
        r"(?i)data:\s*text/html",
        r"(?i)data:\s*image/svg\+xml",

        # URL编码的XSS
        r"(?i)(%3C|%3E|%3Cscript|%3Cimg|%3Ca)",

        # 十六进制编码
        r"(?i)(&#x3c;|&#60;|&#lt;)",

        # CSS expression
        r"(?i)style\s*=\s*['\"][^'\"]*expression",

        # 事件处理器（简化版）
        r"(?i)(onabort|onactivate|onafterprint|onafterupdate|onbeforeactivate|onbeforecopy|onbeforecut|onbeforedeactivate|onbeforeeditfocus|onbeforepaste|onbeforeprint|onbeforeunload|onbeforeupdate|onblur|onbounce|oncellchange|onchange|onclick|oncontextmenu|oncontrolselect|oncopy|oncut|ondataavailable|ondatasetchanged|ondatasetcomplete|ondblclick|ondeactivate|ondrag|ondragend|ondragenter|ondragleave|ondragover|ondragstart|ondrop|onerror|onerrorupdate|onfilterchange|onfinish|onfocus|onfocusin|onfocusout|onhelp|onkeydown|onkeypress|onkeyup|onlayoutcomplete|onload|onlosecapture|onmousedown|onmouseenter|onmouseleave|onmousemove|onmouseout|onmouseover|onmouseup|onmousewheel|onmove|onmoveend|onmovestart|onpaste|onpropertychange|onreadystatechange|onreset|onresize|onresizeend|onresizestart|onrowenter|onrowexit|onrowsdelete|onrowsinserted|onscroll|onselect|onselectionchange|onselectstart|onstart|onstop|onsubmit|onunload)",
    ]

    # 常见的XSS payload特征
    PAYLOAD_PATTERNS = [
        r"(?i)<(script|iframe|object|embed|svg|img|body|html)[^>]*>",
        r"(?i)alert\s*\(|confirm\s*\(|prompt\s*\(",
        r"(?i)document\.(cookie|location|write|writeln)",
        r"(?i)window\.(location|open|history)",
        r"(?i)fromCharCode\(|String\.fromCharCode",
    ]

    def __init__(self):
        self.compiled_patterns = [re.compile(p) for p in self.PATTERNS]
        self.compiled_payload_patterns = [re.compile(p) for p in self.PAYLOAD_PATTERNS]

    def analyze(self, request_data: Dict[str, Any]) -> Dict[str, Any]:
        """
        分析请求是否包含XSS攻击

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
            if header_name.lower() in ['user-agent', 'referer', 'cookie']:
                matched = self._check_string(str(header_value), f"Header:{header_name}")
                if matched:
                    detected = True
                    matched_patterns.extend(matched['patterns'])
                    confidence = max(confidence, matched['confidence'])
                    details.append(f"Header {header_name}检测: {matched['details']}")

        # 计算严重程度
        severity = self._calculate_severity(confidence, matched_patterns)

        return {
            'detected': detected,
            'confidence': confidence,
            'severity': severity,
            'details': '; '.join(details) if details else 'Potential XSS attack detected',
            'matched_patterns': matched_patterns
        }

    def _check_string(self, text: str, source: str) -> Dict[str, Any]:
        """检查字符串中的XSS模式"""
        matches = []

        for pattern in self.compiled_patterns:
            if pattern.search(text):
                matches.append(pattern.pattern)

        for pattern in self.compiled_payload_patterns:
            if pattern.search(text):
                matches.append(pattern.pattern)

        if not matches:
            return {}

        # 计算置信度
        match_count = len(matches)
        confidence = min(0.5 + (match_count * 0.1), 1.0)

        # 检查特殊的高风险模式
        if any('script' in m.lower() for m in matches):
            confidence = min(confidence + 0.2, 1.0)

        print(f"[XSS] {source} matched {len(matches)} patterns, confidence: {confidence:.2f}")
        print(f"[XSS] Text: {text[:100]}")

        return {
            'patterns': matches,
            'confidence': confidence,
            'details': f'检测到{len(matches)}个XSS模式'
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
