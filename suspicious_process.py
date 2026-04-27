#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
可疑进程模拟脚本 - 用于测试监控工具
此脚本会发起对外连接，应该被监控工具检测到
"""

import socket
import time
import sys

def make_connection(host, port, duration=10):
    """
    建立到指定主机和端口的连接
    """
    try:
        print(f"尝试连接到 {host}:{port}...")
        
        # 创建socket连接
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(5.0)
        
        # 尝试连接
        result = sock.connect_ex((host, port))
        
        if result == 0:
            print(f"成功连接到 {host}:{port}")
            print(f"连接将保持 {duration} 秒...")
            
            # 保持连接一段时间，让监控工具有机会检测到
            time.sleep(duration)
            
            # 关闭连接
            sock.close()
            print(f"连接已关闭")
            return True
        else:
            print(f"连接失败，错误码: {result}")
            return False
            
    except socket.error as e:
        print(f"连接错误: {e}")
        return False
    except Exception as e:
        print(f"未知错误: {e}")
        return False

def main():
    """
    主函数
    """
    # 定义一些不在白名单中的目标
    # 注意：这些目标应该是不在 whitelist.json 中的
    # 我们使用一些常见的测试地址，但使用非标准端口
    
    test_targets = [
        # 不在默认白名单中的目标
        ("example.com", 8080),      # 非标准HTTP端口
        ("google.com", 8443),        # 非标准HTTPS端口
        ("baidu.com", 8080),         # 非标准HTTP端口
        ("1.1.1.1", 5353),           # 非标准DNS端口
        ("github.com", 2222),        # 非标准SSH端口
    ]
    
    if len(sys.argv) > 1:
        # 从命令行参数获取目标
        host = sys.argv[1]
        port = int(sys.argv[2]) if len(sys.argv) > 2 else 8080
        duration = int(sys.argv[3]) if len(sys.argv) > 3 else 10
        
        make_connection(host, port, duration)
    else:
        # 随机选择一个目标进行测试
        import random
        target = random.choice(test_targets)
        
        print(f"可疑进程启动，PID: {os.getpid() if 'os' in dir() else 'unknown'}")
        print(f"将发起对外连接到: {target[0]}:{target[1]}")
        print(f"这个连接应该被监控工具检测为可疑连接")
        print("-" * 60)
        
        # 导入os模块
        import os
        print(f"进程ID: {os.getpid()}")
        
        # 发起连接
        make_connection(target[0], target[1], duration=15)

if __name__ == "__main__":
    main()
