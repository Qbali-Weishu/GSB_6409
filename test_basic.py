#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
基本功能测试脚本
测试监控工具的核心功能
"""

import sys
sys.path.insert(0, '.')
from monitor import ConnectionMonitor

# 创建模拟的args对象
class Args:
    interface = 'all'
    whitelist = 'whitelist.json'
    interval = 1.0
    alert_mode = 'both'
    daemon = False

args = Args()

# 创建监控器
print("=" * 60)
print("安全运维监控工具 - 基本功能测试")
print("=" * 60)

monitor = ConnectionMonitor(args)

# 测试获取连接
print("\n[测试1] 获取系统网络连接...")
connections = monitor.get_connections()

if connections:
    print(f"✓ 成功获取 {len(connections)} 个网络连接")
    # 显示前3个连接的信息
    for i, conn in enumerate(connections[:3]):
        print(f"\n连接 {i+1}:")
        print(f"  进程名: {conn['process_name']}")
        print(f"  PID: {conn['pid']}")
        print(f"  本地: {conn['local_ip']}:{conn['local_port']}")
        print(f"  远程: {conn['remote_ip']}:{conn['remote_port']}")
else:
    print("✗ 未获取到网络连接")

# 测试白名单加载
print("\n[测试2] 白名单加载测试...")
processes = monitor.whitelist.get("processes", [])
ips = monitor.whitelist.get("remote_ips", [])
ports = monitor.whitelist.get("remote_ports", [])
patterns = monitor.whitelist.get("patterns", [])

print(f"✓ 白名单进程数: {len(processes)}")
print(f"✓ 白名单IP数: {len(ips)}")
print(f"✓ 白名单端口数: {len(ports)}")
print(f"✓ 白名单模式数: {len(patterns)}")

# 测试白名单检查功能
print("\n[测试3] 白名单检查功能测试...")

# 创建一个模拟的连接
test_connection_allowed = {
    'process_name': 'Google Chrome',  # 在白名单中
    'remote_ip': '8.8.8.8',  # 在白名单中
    'remote_port': '443'  # 在白名单中
}

test_connection_blocked = {
    'process_name': 'unknown_process',  # 不在白名单中
    'remote_ip': '1.2.3.4',  # 不在白名单中
    'remote_port': '9999'  # 不在白名单中
}

is_allowed = monitor.is_whitelisted(test_connection_allowed)
print(f"  允许的连接检查: {'✓ 通过' if is_allowed else '✗ 失败'}")

is_blocked = monitor.is_whitelisted(test_connection_blocked)
print(f"  阻止的连接检查: {'✓ 通过' if not is_blocked else '✗ 失败'}")

# 测试实际连接的白名单检查
print("\n[测试4] 实际连接白名单检查...")
allowed_count = 0
blocked_count = 0

for conn in connections[:10]:  # 只检查前10个连接
    if conn['remote_ip']:  # 只检查有远程地址的
        is_allowed = monitor.is_whitelisted(conn)
        if is_allowed:
            allowed_count += 1
        else:
            blocked_count += 1
            print(f"  ⚠️  发现可疑连接: {conn['process_name']} -> {conn['remote_ip']}:{conn['remote_port']}")

print(f"  允许的连接数: {allowed_count}")
print(f"  阻止的连接数: {blocked_count}")

print("\n" + "=" * 60)
print("✓ 基本功能测试完成！")
print("=" * 60)
