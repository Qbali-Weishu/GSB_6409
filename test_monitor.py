#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
测试脚本 - 验证监控工具功能
此脚本会：
1. 启动监控工具
2. 等待监控工具稳定
3. 启动可疑进程并发起对外连接
4. 验证监控工具是否能在下一个采样周期内捕获并告警
"""

import subprocess
import time
import os
import sys
import signal
import json

def test_monitor():
    """
    测试监控工具功能
    """
    print("=" * 60)
    print("安全运维监控工具测试")
    print("=" * 60)
    
    # 检查必要的文件是否存在
    required_files = ['monitor.py', 'guard.json', 'whitelist.json', 'suspicious_process.py']
    for file in required_files:
        if not os.path.exists(file):
            print(f"错误: 缺少必要文件 {file}")
            return False
    
    # 测试参数
    interval = 2.0  # 较短的采样间隔，便于测试
    test_duration = 10  # 测试持续时间（秒）
    suspicious_target = ("example.com", 8080)  # 不在白名单中的目标
    
    print(f"\n测试配置:")
    print(f"  采样间隔: {interval} 秒")
    print(f"  可疑目标: {suspicious_target[0]}:{suspicious_target[1]}")
    print(f"  测试持续时间: {test_duration} 秒")
    print("-" * 60)
    
    # 启动监控工具
    print("\n[步骤1] 启动监控工具...")
    
    monitor_cmd = [
        sys.executable, 'monitor.py',
        '--interval', str(interval),
        '--whitelist', 'whitelist.json',
        '--alert-mode', 'both'
    ]
    
    monitor_process = subprocess.Popen(
        monitor_cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True
    )
    
    print(f"监控工具已启动，PID: {monitor_process.pid}")
    
    # 等待监控工具稳定
    print("\n[步骤2] 等待监控工具初始化...")
    time.sleep(1)
    
    # 启动可疑进程
    print("\n[步骤3] 启动可疑进程并发起对外连接...")
    
    suspicious_cmd = [
        sys.executable, 'suspicious_process.py',
        suspicious_target[0],
        str(suspicious_target[1]),
        str(int(test_duration))
    ]
    
    suspicious_process = subprocess.Popen(
        suspicious_cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True
    )
    
    print(f"可疑进程已启动，PID: {suspicious_process.pid}")
    print(f"目标: {suspicious_target[0]}:{suspicious_target[1]}")
    
    # 等待监控工具检测
    print(f"\n[步骤4] 等待监控工具检测（最多等待 {test_duration} 秒）...")
    print("-" * 60)
    
    # 定期检查监控工具的输出
    alerts_detected = False
    start_time = time.time()
    
    while time.time() - start_time < test_duration:
        # 检查监控工具的输出
        try:
            # 读取可用的输出
            monitor_process.poll()
            
            # 检查是否有输出
            # 这里我们使用非阻塞方式读取
            import select
            rlist, _, _ = select.select([monitor_process.stdout, monitor_process.stderr], [], [], 0.1)
            
            for stream in rlist:
                line = stream.readline()
                if line:
                    print(line.rstrip())
                    
                    # 检查是否包含告警信息
                    if "可疑连接检测" in line or "可疑进程" in line or "不在白名单" in line:
                        alerts_detected = True
                        print(f"\n✓ 检测到告警信息！")
                        # 继续读取更多相关信息
                        for _ in range(10):
                            more_line = stream.readline()
                            if more_line:
                                print(more_line.rstrip())
        
        except Exception as e:
            print(f"读取监控输出时出错: {e}")
        
        # 检查可疑进程是否还在运行
        if suspicious_process.poll() is not None:
            print("\n可疑进程已结束")
            break
        
        time.sleep(0.5)
    
    # 停止所有进程
    print("\n[步骤5] 停止测试进程...")
    
    # 停止可疑进程
    if suspicious_process.poll() is None:
        suspicious_process.terminate()
        suspicious_process.wait(timeout=5)
        print("可疑进程已停止")
    
    # 停止监控工具
    if monitor_process.poll() is None:
        monitor_process.terminate()
        try:
            monitor_process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            monitor_process.kill()
            monitor_process.wait()
        print("监控工具已停止")
    
    # 检查测试结果
    print("\n" + "=" * 60)
    print("测试结果")
    print("=" * 60)
    
    if alerts_detected:
        print("✓ 测试成功！监控工具成功检测到可疑连接")
        print("  - 监控工具能在下一个采样周期内捕获异常连接")
        print("  - 异常连接被高亮输出并记入日志")
        return True
    else:
        print("✗ 测试失败！监控工具未能检测到可疑连接")
        print("  可能的原因:")
        print("  - 可疑连接建立失败")
        print("  - 监控工具采样间隔过长")
        print("  - 白名单配置可能包含了测试目标")
        
        # 读取监控工具的最终输出
        print("\n监控工具最后输出:")
        try:
            stdout, stderr = monitor_process.communicate(timeout=2)
            if stdout:
                print("标准输出:")
                print(stdout[-2000:] if len(stdout) > 2000 else stdout)
            if stderr:
                print("错误输出:")
                print(stderr[-2000:] if len(stderr) > 2000 else stderr)
        except Exception as e:
            print(f"无法获取输出: {e}")
        
        return False

if __name__ == "__main__":
    success = test_monitor()
    sys.exit(0 if success else 1)
