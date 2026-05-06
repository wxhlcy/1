// 主要的JavaScript功能

// 页面加载完成后执行
$(document).ready(function() {
    // 自动更新统计数据
    if ($('.dashboard').length > 0) {
        setInterval(updateStatistics, 30000); // 每30秒更新一次
    }
});

// 更新统计数据
function updateStatistics() {
    $.get('/api/statistics', function(data) {
        if (data.success) {
            updateStatValue('.stat-card.critical .stat-value', data.data.statistics.total_alerts);
            updateStatValue('.stat-card.high .stat-value', data.data.statistics.today_alerts);
            updateStatValue('.stat-card.warning .stat-value', data.data.block_stats.total_blocked);
            updateStatValue('.stat-card.info .stat-value', data.data.block_stats.total_attacks);
        }
    });
}

// 更新统计值
function updateStatValue(selector, value) {
    const element = $(selector);
    const currentValue = parseInt(element.text());
    const newValue = parseInt(value);

    if (currentValue !== newValue) {
        element.fadeOut(200, function() {
            $(this).text(newValue).fadeIn(200);
        });
    }
}

// 封禁IP的通用函数
function blockIP(ip, reason, durationHours, callback) {
    if (!confirm(`确定要封禁IP ${ip} 吗？`)) {
        return false;
    }

    const requestData = {
        reason: reason || 'Manual block',
        duration_hours: durationHours || 1
    };

    $.ajax({
        url: `/api/blocked/${ip}`,
        method: 'POST',
        contentType: 'application/json',
        data: JSON.stringify(requestData),
        success: function(response) {
            if (callback) {
                callback(response);
            } else if (response.success) {
                alert('IP封禁成功！');
                location.reload();
            } else {
                alert('封禁失败：' + response.message);
            }
        },
        error: function(xhr, status, error) {
            alert('封禁失败：' + error);
        }
    });
}

// 解封IP的通用函数
function unblockIP(ip, callback) {
    if (!confirm(`确定要解封IP ${ip} 吗？`)) {
        return false;
    }

    $.ajax({
        url: `/api/blocked/${ip}`,
        method: 'DELETE',
        success: function(response) {
            if (callback) {
                callback(response);
            } else if (response.success) {
                alert('IP解封成功！');
                location.reload();
            } else {
                alert('解封失败：' + response.message);
            }
        },
        error: function(xhr, status, error) {
            alert('解封失败：' + error);
        }
    });
}

// 显示通知
function showNotification(message, type = 'info') {
    const notification = $(`
        <div class="notification ${type}">
            ${message}
            <button class="close-notification">&times;</button>
        </div>
    `);

    $('body').append(notification);

    // 3秒后自动消失
    setTimeout(function() {
        notification.fadeOut(300, function() {
            $(this).remove();
        });
    }, 3000);

    // 点击关闭按钮
    notification.find('.close-notification').on('click', function() {
        notification.remove();
    });
}

// 格式化时间
function formatDateTime(dateString) {
    const date = new Date(dateString);
    return date.toLocaleString('zh-CN', {
        year: 'numeric',
        month: '2-digit',
        day: '2-digit',
        hour: '2-digit',
        minute: '2-digit',
        second: '2-digit'
    });
}

// 获取相对时间
function getRelativeTime(dateString) {
    const date = new Date(dateString);
    const now = new Date();
    const diff = Math.floor((now - date) / 1000); // 秒差

    if (diff < 60) {
        return '刚刚';
    } else if (diff < 3600) {
        return Math.floor(diff / 60) + '分钟前';
    } else if (diff < 86400) {
        return Math.floor(diff / 3600) + '小时前';
    } else if (diff < 2592000) {
        return Math.floor(diff / 86400) + '天前';
    } else {
        return formatDateTime(dateString);
    }
}

// 验证IP地址格式
function isValidIP(ip) {
    const ipv4Regex = /^(\d{1,3}\.){3}\d{1,3}$/;
    const ipv6Regex = /^([0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}$/;

    return ipv4Regex.test(ip) || ipv6Regex.test(ip);
}

// 加载动画
function showLoading() {
    const loading = $(`
        <div class="loading-overlay">
            <div class="loading-spinner"></div>
            <div class="loading-text">加载中...</div>
        </div>
    `);
    $('body').append(loading);
    return loading;
}

function hideLoading(loadingElement) {
    loadingElement.fadeOut(300, function() {
        $(this).remove();
    });
}

// 导出数据为CSV
function exportToCSV(data, filename) {
    if (!data || data.length === 0) {
        alert('没有数据可导出');
        return;
    }

    const headers = Object.keys(data[0]).join(',');
    const rows = data.map(row => Object.values(row).map(value => {
        if (typeof value === 'string') {
            return `"${value.replace(/"/g, '""')}"`;
        }
        return value;
    }).join(','));

    const csv = [headers, ...rows].join('\n');

    const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
    const link = document.createElement('a');
    const url = URL.createObjectURL(blob);

    link.setAttribute('href', url);
    link.setAttribute('download', filename);
    link.style.visibility = 'hidden';

    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
}

// 防抖函数
function debounce(func, wait) {
    let timeout;
    return function executedFunction(...args) {
        const later = () => {
            clearTimeout(timeout);
            func(...args);
        };
        clearTimeout(timeout);
        timeout = setTimeout(later, wait);
    };
}

// 节流函数
function throttle(func, limit) {
    let inThrottle;
    return function(...args) {
        if (!inThrottle) {
            func.apply(this, args);
            inThrottle = true;
            setTimeout(() => inThrottle = false, limit);
        }
    };
}

// 确认对话框的增强版
function confirmAction(message, onConfirm, onCancel) {
    const confirmed = window.confirm(message);
    if (confirmed) {
        if (onConfirm) onConfirm();
    } else {
        if (onCancel) onCancel();
    }
    return confirmed;
}

// 键盘快捷键
document.addEventListener('keydown', function(e) {
    // Ctrl + R 刷新页面（阻止默认刷新）
    if (e.ctrlKey && e.key === 'r') {
        e.preventDefault();
        location.reload();
    }

    // ESC 关闭所有模态框
    if (e.key === 'Escape') {
        $('.modal').hide();
    }
});

// 添加通知样式到页面
$('<style>')
    .prop('type', 'text/css')
    .html(`
        .notification {
            position: fixed;
            top: 20px;
            right: 20px;
            padding: 15px 25px;
            border-radius: 5px;
            color: white;
            z-index: 10000;
            animation: slideIn 0.3s ease;
            box-shadow: 0 4px 12px rgba(0,0,0,0.15);
        }
        .notification.success { background: #00C851; }
        .notification.error { background: #ff4444; }
        .notification.warning { background: #ffbb33; color: #333; }
        .notification.info { background: #33b5e5; }
        .close-notification {
            background: none;
            border: none;
            color: white;
            font-size: 20px;
            cursor: pointer;
            float: right;
            margin-left: 15px;
        }
        @keyframes slideIn {
            from { transform: translateX(100%); opacity: 0; }
            to { transform: translateX(0); opacity: 1; }
        }
        .loading-overlay {
            position: fixed;
            top: 0;
            left: 0;
            width: 100%;
            height: 100%;
            background: rgba(0,0,0,0.5);
            display: flex;
            flex-direction: column;
            justify-content: center;
            align-items: center;
            z-index: 10000;
        }
        .loading-spinner {
            width: 50px;
            height: 50px;
            border: 5px solid #f3f3f3;
            border-top: 5px solid #667eea;
            border-radius: 50%;
            animation: spin 1s linear infinite;
        }
        .loading-text {
            margin-top: 20px;
            color: white;
            font-size: 18px;
        }
        @keyframes spin {
            0% { transform: rotate(0deg); }
            100% { transform: rotate(360deg); }
        }
    `)
    .appendTo('head');
