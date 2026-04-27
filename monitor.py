#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
安全运维监控工具 - 监控系统进程对外通信
检测不在白名单中的可疑连接
"""

import argparse
import json
import time
import subprocess
import re
import logging
import os
import sys
from datetime import datetime
from collections import defaultdict

class ANSI:
    """ANSI颜色代码"""
    RED = '\033[91m'
    GREEN = '\033[92m'
    YELLOW = '\033[93m'
    BLUE = '\033[94m'
    MAGENTA = '\033[95m'
    CYAN = '\033[96m'
    BOLD = '\033[1m'
    RESET = '\033[0m'

class ConnectionMonitor:
    """网络连接监控器"""
    
    def __init__(self, args):
        self.interface = args.interface
        self.whitelist_path = args.whitelist
        self.interval = args.interval
        self.alert_mode = args.alert_mode
        self.seen_connections = set()
        
        # 先配置日志
        log_filename = f"connection_monitor_{datetime.now().strftime('%Y%m%d_%H%M%S')}.log"
        logging.basicConfig(
            level=logging.INFO,
            format='%(asctime)s - %(levelname)s - %(message)s',
            handlers=[
                logging.FileHandler(log_filename),
                logging.StreamHandler()
            ]
        )
        self.logger = logging.getLogger(__name__)
        self.log_filename = log_filename
        
        # 然后加载白名单
        self.whitelist = self.load_whitelist()

    def load_whitelist(self):
        """加载白名单文件"""
        if not os.path.exists(self.whitelist_path):
            self.logger.warning(f"白名单文件不存在: {self.whitelist_path}，将监控所有连接")
            return {
                "processes": [],
                "remote_ips": [],
                "remote_ports": []
            }
        
        try:
            with open(self.whitelist_path, 'r', encoding='utf-8') as f:
                whitelist = json.load(f)
            self.logger.info(f"成功加载白名单文件: {self.whitelist_path}")
            return whitelist
        except Exception as e:
            self.logger.error(f"加载白名单文件失败: {e}")
            return {
                "processes": [],
                "remote_ips": [],
                "remote_ports": []
            }

    def get_connections(self):
        """获取系统网络连接信息"""
        connections = []
        
        # 使用lsof获取网络连接和对应的进程信息
        try:
            # 执行lsof命令获取所有网络连接
            cmd = ['lsof', '-i', '-P', '-n']
            if self.interface and self.interface != 'all':
                cmd.extend(['-i', f'@{self.interface}'])
            
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
            lines = result.stdout.split('\n')
            
            for line in lines[1:]:  # 跳过标题行
                if not line.strip():
                    continue
                
                parts = line.split()
                if len(parts) < 9:
                    continue
                
                # 解析lsof输出
                process_name = parts[0]
                pid = parts[1]
                user = parts[2]
                connection_type = parts[4]  # IPv4或IPv6
                size = parts[5]
                node = parts[6]
                name = parts[8]
                
                # 只处理TCP和UDP连接
                if connection_type not in ['IPv4', 'IPv6']:
                    continue
                
                # 解析本地和远程地址
                if '->' in name:
                    local, remote = name.split('->')
                else:
                    local = name
                    remote = ''
                
                # 解析本地地址和端口
                if ':' in local:
                    local_parts = local.rsplit(':', 1)
                    local_ip = local_parts[0].strip('*')
                    local_port = local_parts[1] if len(local_parts) > 1 else ''
                else:
                    local_ip = local
                    local_port = ''
                
                # 解析远程地址和端口
                remote_ip = ''
                remote_port = ''
                if remote and ':' in remote:
                    remote_parts = remote.rsplit(':', 1)
                    remote_ip = remote_parts[0].strip('*')
                    remote_port = remote_parts[1] if len(remote_parts) > 1 else ''
                
                # 连接状态
                state = ''
                if len(parts) > 9:
                    state = parts[9]
                
                connections.append({
                    'process_name': process_name,
                    'pid': pid,
                    'user': user,
                    'local_ip': local_ip,
                    'local_port': local_port,
                    'remote_ip': remote_ip,
                    'remote_port': remote_port,
                    'state': state,
                    'timestamp': datetime.now().isoformat()
                })
        
        except Exception as e:
            self.logger.error(f"获取网络连接信息失败: {e}")
        
        return connections

    def is_whitelisted(self, connection):
        """检查连接是否在白名单中"""
        process_name = connection['process_name']
        remote_ip = connection['remote_ip']
        remote_port = connection['remote_port']
        
        # 如果没有远程地址，可能是监听端口，暂时忽略
        if not remote_ip:
            return True
        
        # 检查进程名白名单
        if process_name in self.whitelist.get('processes', []):
            return True
        
        # 检查远程IP白名单
        if remote_ip in self.whitelist.get('remote_ips', []):
            return True
        
        # 检查远程端口白名单
        if remote_port in self.whitelist.get('remote_ports', []):
            return True
        
        # 检查通配符规则
        for pattern in self.whitelist.get('patterns', []):
            if re.match(pattern, f"{process_name}:{remote_ip}:{remote_port}"):
                return True
        
        return False

    def check_connections(self):
        """检查所有连接并报告异常"""
        connections = self.get_connections()
        new_alerts = []
        
        for conn in connections:
            # 生成唯一标识符
            conn_id = f"{conn['process_name']}:{conn['pid']}:{conn['remote_ip']}:{conn['remote_port']}"
            
            # 只检查有远程连接的
            if not conn['remote_ip']:
                continue
            
            # 检查是否在白名单
            is_allowed = self.is_whitelisted(conn)
            
            if not is_allowed:
                # 新发现的异常连接
                if conn_id not in self.seen_connections:
                    self.seen_connections.add(conn_id)
                    new_alerts.append(conn)
                    
                    # 根据告警模式处理
                    if self.alert_mode == 'log':
                        self.log_alert(conn)
                    elif self.alert_mode == 'console':
                        self.console_alert(conn)
                    elif self.alert_mode == 'both':
                        self.log_alert(conn)
                        self.console_alert(conn)
        
        return new_alerts

    def log_alert(self, conn):
        """将告警记录到日志"""
        alert_msg = (
            f"可疑连接检测 - 进程: {conn['process_name']} (PID: {conn['pid']}), "
            f"本地: {conn['local_ip']}:{conn['local_port']}, "
            f"远程: {conn['remote_ip']}:{conn['remote_port']}, "
            f"状态: {conn['state']}"
        )
        self.logger.warning(alert_msg)

    def console_alert(self, conn):
        """在控制台高亮显示告警"""
        print(f"\n{ANSI.RED}{ANSI.BOLD}⚠️  可疑连接检测 ⚠️{ANSI.RESET}")
        print(f"{ANSI.MAGENTA}时间: {ANSI.RESET}{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        print(f"{ANSI.CYAN}进程名: {ANSI.RESET}{conn['process_name']}")
        print(f"{ANSI.CYAN}PID: {ANSI.RESET}{conn['pid']}")
        print(f"{ANSI.CYAN}用户: {ANSI.RESET}{conn['user']}")
        print(f"{ANSI.CYAN}本地地址: {ANSI.RESET}{conn['local_ip']}:{conn['local_port']}")
        print(f"{ANSI.CYAN}远程地址: {ANSI.RESET}{ANSI.RED}{conn['remote_ip']}:{conn['remote_port']}{ANSI.RESET}")
        print(f"{ANSI.CYAN}状态: {ANSI.RESET}{conn['state']}")
        print("-" * 60)

    def run(self):
        """启动监控循环"""
        print(f"{ANSI.GREEN}{ANSI.BOLD}安全运维监控工具启动{ANSI.RESET}")
        print(f"{ANSI.CYAN}监控网卡: {self.interface if self.interface else '所有网卡'}{ANSI.RESET}")
        print(f"{ANSI.CYAN}白名单文件: {self.whitelist_path}{ANSI.RESET}")
        print(f"{ANSI.CYAN}采样间隔: {self.interval}秒{ANSI.RESET}")
        print(f"{ANSI.CYAN}告警模式: {self.alert_mode}{ANSI.RESET}")
        print(f"{ANSI.CYAN}日志文件: {self.log_filename}{ANSI.RESET}")
        print("-" * 60)
        
        try:
            while True:
                # 执行一次检查
                alerts = self.check_connections()
                
                if not alerts:
                    self.logger.debug("本轮扫描未发现可疑连接")
                
                # 等待下一个采样周期
                time.sleep(self.interval)
        
        except KeyboardInterrupt:
            print(f"\n{ANSI.YELLOW}监控已停止{ANSI.RESET}")
            print(f"{ANSI.CYAN}日志文件: {self.log_filename}{ANSI.RESET}")
            self.logger.info("监控工具被用户中断")

def main():
    """主函数"""
    parser = argparse.ArgumentParser(
        description='安全运维监控工具 - 监控系统进程对外通信',
        formatter_class=argparse.RawDescriptionHelpFormatter
    )
    
    parser.add_argument(
        '--interface', '-i',
        default='all',
        help='指定监控的网卡，默认监控所有网卡'
    )
    
    parser.add_argument(
        '--whitelist', '-w',
        default='whitelist.json',
        help='白名单文件路径，默认: whitelist.json'
    )
    
    parser.add_argument(
        '--interval', '-t',
        type=float,
        default=5.0,
        help='采样间隔（秒），默认: 5秒'
    )
    
    parser.add_argument(
        '--alert-mode', '-a',
        choices=['log', 'console', 'both'],
        default='both',
        help='告警模式: log(仅日志), console(仅控制台), both(两者都有)，默认: both'
    )
    
    parser.add_argument(
        '--daemon', '-d',
        action='store_true',
        help='以后台进程方式运行'
    )
    
    args = parser.parse_args()
    
    # 如果是守护进程模式
    if args.daemon:
        # 创建子进程
        try:
            pid = os.fork()
            if pid > 0:
                print(f"监控工具已启动，后台进程PID: {pid}")
                sys.exit(0)
        except OSError as e:
            print(f"fork失败: {e}")
            sys.exit(1)
        
        # 子进程继续
        os.setsid()
        try:
            pid = os.fork()
            if pid > 0:
                sys.exit(0)
        except OSError as e:
            print(f"fork失败: {e}")
            sys.exit(1)
        
        # 重定向标准输入输出
        sys.stdout.flush()
        sys.stderr.flush()
        with open('/dev/null', 'r') as f:
            os.dup2(f.fileno(), sys.stdin.fileno())
        with open('monitor_stdout.log', 'a+') as f:
            os.dup2(f.fileno(), sys.stdout.fileno())
        with open('monitor_stderr.log', 'a+') as f:
            os.dup2(f.fileno(), sys.stderr.fileno())
    
    # 创建监控器并运行
    monitor = ConnectionMonitor(args)
    monitor.run()

if __name__ == "__main__":
    main()
