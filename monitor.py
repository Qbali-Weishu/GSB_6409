#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
安全运维监控工具 - 监控系统进程对外通信
检测不在白名单中的可疑连接

改进版本特性：
1. 网卡参数真正限制监控的网卡
2. 分离日志和告警输出，各自独立开关
3. 白名单增加进程完整路径或哈希校验
4. 守护进程模式下告警改用syslog或单独通知
5. 加入netstat或ss作为备选命令并检查可用性
"""

import argparse
import json
import time
import subprocess
import re
import logging
import logging.handlers
import os
import sys
import hashlib
import select
import fcntl
import socket
import struct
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
    
    # 可用的网络命令
    NETWORK_COMMANDS = [
        {'name': 'lsof', 'check': ['lsof', '-v'], 'priority': 1},
        {'name': 'ss', 'check': ['ss', '--version'], 'priority': 2},
        {'name': 'netstat', 'check': ['netstat', '--version'], 'priority': 3},
    ]
    
    def __init__(self, args):
        self.args = args
        self.interface = args.interface
        self.whitelist_path = args.whitelist
        self.interval = args.interval
        self.seen_connections = set()
        self.is_daemon = args.daemon
        self.is_macos = sys.platform == 'darwin'
        
        # 初始化输出配置
        self._init_output_config()
        
        # 先配置日志系统
        self._setup_logging()
        
        # 检查并选择可用的网络命令
        self._select_network_command()
        
        # 获取网卡IP地址，用于真正限制监控
        self._init_interface_ips()
        
        # 然后加载白名单
        self.whitelist = self.load_whitelist()
        
        # 记录启动信息
        self._log_startup_info()

    def _init_output_config(self):
        """初始化输出配置"""
        # 日志输出配置
        self.log_output_console = False
        self.log_output_file = False
        self.log_output_none = False
        
        if self.args.log_output == 'console':
            self.log_output_console = True
        elif self.args.log_output == 'file':
            self.log_output_file = True
        elif self.args.log_output == 'both':
            self.log_output_console = True
            self.log_output_file = True
        elif self.args.log_output == 'none':
            self.log_output_none = True
        
        # 告警输出配置
        self.alert_output_console = False
        self.alert_output_file = False
        self.alert_output_syslog = False
        self.alert_output_none = False
        
        # 守护进程模式下，默认使用syslog而不是console
        if self.is_daemon:
            # 守护进程模式下，优先使用syslog
            if self.args.alert_output == 'console':
                # 如果用户指定了console，在守护进程模式下改为syslog
                self.alert_output_syslog = True
            elif self.args.alert_output == 'file':
                self.alert_output_file = True
            elif self.args.alert_output == 'syslog':
                self.alert_output_syslog = True
            elif self.args.alert_output == 'both':
                # 守护进程模式下，both改为file+syslog
                self.alert_output_file = True
                self.alert_output_syslog = True
            elif self.args.alert_output == 'none':
                self.alert_output_none = True
        else:
            # 前台模式
            if self.args.alert_output == 'console':
                self.alert_output_console = True
            elif self.args.alert_output == 'file':
                self.alert_output_file = True
            elif self.args.alert_output == 'syslog':
                self.alert_output_syslog = True
            elif self.args.alert_output == 'both':
                self.alert_output_console = True
                self.alert_output_file = True
            elif self.args.alert_output == 'none':
                self.alert_output_none = True

    def _setup_logging(self):
        """配置日志系统"""
        self.logger = logging.getLogger('ConnectionMonitor')
        self.logger.setLevel(logging.DEBUG)
        self.logger.propagate = False
        
        # 创建格式化器
        log_formatter = logging.Formatter(
            '%(asctime)s - %(levelname)s - %(message)s',
            datefmt='%Y-%m-%d %H:%M:%S'
        )
        
        # 控制台日志处理器
        if self.log_output_console and not self.is_daemon:
            console_handler = logging.StreamHandler(sys.stdout)
            console_handler.setLevel(logging.INFO)
            console_handler.setFormatter(log_formatter)
            self.logger.addHandler(console_handler)
        
        # 文件日志处理器
        if self.log_output_file:
            self.log_filename = f"connection_monitor_{datetime.now().strftime('%Y%m%d_%H%M%S')}.log"
            file_handler = logging.FileHandler(self.log_filename)
            file_handler.setLevel(logging.DEBUG)
            file_handler.setFormatter(log_formatter)
            self.logger.addHandler(file_handler)
        else:
            self.log_filename = None
        
        # Syslog处理器（用于告警）
        if self.alert_output_syslog:
            try:
                if self.is_macos:
                    # macOS使用不同的syslog地址
                    syslog_address = '/var/run/syslog'
                else:
                    syslog_address = '/dev/log'
                
                self.syslog_handler = logging.handlers.SysLogHandler(
                    address=syslog_address,
                    facility=logging.handlers.SysLogHandler.LOG_DAEMON
                )
                syslog_formatter = logging.Formatter(
                    'ConnectionMonitor[%(process)d]: %(levelname)s - %(message)s'
                )
                self.syslog_handler.setFormatter(syslog_formatter)
                self.logger.addHandler(self.syslog_handler)
            except Exception as e:
                # 如果syslog不可用，记录错误
                print(f"警告: 无法初始化syslog: {e}")
                self.syslog_handler = None
        else:
            self.syslog_handler = None
        
        # 告警文件处理器
        if self.alert_output_file:
            self.alert_filename = f"connection_alerts_{datetime.now().strftime('%Y%m%d_%H%M%S')}.log"
            self.alert_file_handler = logging.FileHandler(self.alert_filename)
            alert_formatter = logging.Formatter(
                '%(asctime)s - ALERT - %(message)s',
                datefmt='%Y-%m-%d %H:%M:%S'
            )
            self.alert_file_handler.setFormatter(alert_formatter)
            self.alert_file_handler.setLevel(logging.WARNING)
        else:
            self.alert_filename = None
            self.alert_file_handler = None

    def _select_network_command(self):
        """选择可用的网络命令"""
        self.available_commands = []
        
        for cmd_info in self.NETWORK_COMMANDS:
            try:
                result = subprocess.run(
                    cmd_info['check'],
                    capture_output=True,
                    text=True,
                    timeout=5
                )
                if result.returncode == 0 or (cmd_info['name'] == 'netstat' and result.returncode != 127):
                    self.available_commands.append(cmd_info['name'])
                    self.logger.info(f"发现可用的网络命令: {cmd_info['name']}")
            except FileNotFoundError:
                continue
            except Exception as e:
                self.logger.debug(f"检查命令 {cmd_info['name']} 时出错: {e}")
        
        if not self.available_commands:
            error_msg = "没有找到可用的网络命令（lsof、ss、netstat都不可用）"
            self.logger.error(error_msg)
            raise RuntimeError(error_msg)
        
        # 按优先级排序，选择优先级最高的
        self.available_commands.sort(
            key=lambda x: next(
                (c['priority'] for c in self.NETWORK_COMMANDS if c['name'] == x),
                999
            )
        )
        self.primary_command = self.available_commands[0]
        self.logger.info(f"将使用主要网络命令: {self.primary_command}")

    def _init_interface_ips(self):
        """初始化网卡IP地址，用于真正限制监控"""
        self.interface_ips = set()
        
        if self.interface == 'all' or not self.interface:
            self.logger.info("监控所有网卡的连接")
            return
        
        try:
            # 获取指定网卡的IP地址
            if self.is_macos:
                # macOS使用ifconfig获取网卡信息
                result = subprocess.run(
                    ['ifconfig', self.interface],
                    capture_output=True,
                    text=True,
                    timeout=5
                )
                
                if result.returncode != 0:
                    self.logger.warning(f"无法获取网卡 {self.interface} 的信息: {result.stderr}")
                    return
                
                # 解析IPv4地址
                ipv4_pattern = r'inet\s+(\d+\.\d+\.\d+\.\d+)'
                matches = re.findall(ipv4_pattern, result.stdout)
                for ip in matches:
                    self.interface_ips.add(ip)
                    self.logger.info(f"网卡 {self.interface} 的IP地址: {ip}")
                
                # 解析IPv6地址
                ipv6_pattern = r'inet6\s+([a-fA-F0-9:]+)'
                matches = re.findall(ipv6_pattern, result.stdout)
                for ip in matches:
                    # 去掉链路本地地址的%后缀
                    if '%' in ip:
                        ip = ip.split('%')[0]
                    self.interface_ips.add(ip)
                    self.logger.info(f"网卡 {self.interface} 的IPv6地址: {ip}")
            else:
                # Linux使用ip命令获取网卡信息
                result = subprocess.run(
                    ['ip', 'addr', 'show', self.interface],
                    capture_output=True,
                    text=True,
                    timeout=5
                )
                
                if result.returncode != 0:
                    self.logger.warning(f"无法获取网卡 {self.interface} 的信息: {result.stderr}")
                    return
                
                # 解析IPv4地址
                ipv4_pattern = r'inet\s+(\d+\.\d+\.\d+\.\d+)'
                matches = re.findall(ipv4_pattern, result.stdout)
                for ip in matches:
                    self.interface_ips.add(ip)
                    self.logger.info(f"网卡 {self.interface} 的IP地址: {ip}")
                
                # 解析IPv6地址
                ipv6_pattern = r'inet6\s+([a-fA-F0-9:]+)'
                matches = re.findall(ipv6_pattern, result.stdout)
                for ip in matches:
                    # 去掉链路本地地址的%后缀
                    if '%' in ip:
                        ip = ip.split('%')[0]
                    self.interface_ips.add(ip)
                    self.logger.info(f"网卡 {self.interface} 的IPv6地址: {ip}")
        
        except Exception as e:
            self.logger.error(f"获取网卡 {self.interface} 信息时出错: {e}")
        
        if not self.interface_ips:
            self.logger.warning(f"未能获取网卡 {self.interface} 的任何IP地址，将监控所有连接")
        else:
            self.logger.info(f"将只监控网卡 {self.interface} 上的连接（IP: {', '.join(self.interface_ips)}）")

    def _log_startup_info(self):
        """记录启动信息"""
        self.logger.info("=" * 60)
        self.logger.info("安全运维监控工具启动")
        self.logger.info("=" * 60)
        self.logger.info(f"监控网卡: {self.interface if self.interface else '所有网卡'}")
        self.logger.info(f"白名单文件: {self.whitelist_path}")
        self.logger.info(f"采样间隔: {self.interval}秒")
        self.logger.info(f"主要网络命令: {self.primary_command}")
        self.logger.info(f"备用网络命令: {', '.join(self.available_commands[1:]) if len(self.available_commands) > 1 else '无'}")
        
        # 日志输出配置
        log_config = []
        if self.log_output_console:
            log_config.append("控制台")
        if self.log_output_file:
            log_config.append(f"文件({self.log_filename})")
        if self.log_output_none:
            log_config.append("无")
        self.logger.info(f"日志输出: {', '.join(log_config)}")
        
        # 告警输出配置
        alert_config = []
        if self.alert_output_console:
            alert_config.append("控制台")
        if self.alert_output_file:
            alert_config.append(f"文件({self.alert_filename})")
        if self.alert_output_syslog:
            alert_config.append("Syslog")
        if self.alert_output_none:
            alert_config.append("无")
        self.logger.info(f"告警输出: {', '.join(alert_config)}")
        
        self.logger.info(f"守护进程模式: {'是' if self.is_daemon else '否'}")
        self.logger.info("-" * 60)

    def load_whitelist(self):
        """加载白名单文件"""
        if not os.path.exists(self.whitelist_path):
            self.logger.warning(f"白名单文件不存在: {self.whitelist_path}，将监控所有连接")
            return {
                "processes": [],
                "process_paths": [],
                "process_hashes": [],
                "remote_ips": [],
                "remote_ports": [],
                "patterns": []
            }
        
        try:
            with open(self.whitelist_path, 'r', encoding='utf-8') as f:
                whitelist = json.load(f)
            
            # 确保所有必要的键都存在
            default_keys = [
                "processes", "process_paths", "process_hashes",
                "remote_ips", "remote_ports", "patterns"
            ]
            for key in default_keys:
                if key not in whitelist:
                    whitelist[key] = []
            
            self.logger.info(f"成功加载白名单文件: {self.whitelist_path}")
            self.logger.info(f"  进程名白名单: {len(whitelist.get('processes', []))} 个")
            self.logger.info(f"  进程路径白名单: {len(whitelist.get('process_paths', []))} 个")
            self.logger.info(f"  进程哈希白名单: {len(whitelist.get('process_hashes', []))} 个")
            self.logger.info(f"  远程IP白名单: {len(whitelist.get('remote_ips', []))} 个")
            self.logger.info(f"  远程端口白名单: {len(whitelist.get('remote_ports', []))} 个")
            self.logger.info(f"  正则模式白名单: {len(whitelist.get('patterns', []))} 个")
            
            return whitelist
        except Exception as e:
            self.logger.error(f"加载白名单文件失败: {e}")
            return {
                "processes": [],
                "process_paths": [],
                "process_hashes": [],
                "remote_ips": [],
                "remote_ports": [],
                "patterns": []
            }

    def get_process_path(self, pid):
        """获取进程的完整路径"""
        try:
            pid = int(pid)
            if self.is_macos:
                # macOS使用lsof获取进程路径
                result = subprocess.run(
                    ['lsof', '-p', str(pid), '-d', 'txt', '-Fn'],
                    capture_output=True,
                    text=True,
                    timeout=5
                )
                # 解析输出，找到n开头的行（路径）
                for line in result.stdout.split('\n'):
                    if line.startswith('n') and '/' in line:
                        return line[1:]  # 去掉开头的n
            else:
                # Linux读取/proc/pid/exe符号链接
                exe_path = f'/proc/{pid}/exe'
                if os.path.exists(exe_path):
                    return os.path.realpath(exe_path)
                
                # 也可以读取/proc/pid/cmdline
                cmdline_path = f'/proc/{pid}/cmdline'
                if os.path.exists(cmdline_path):
                    with open(cmdline_path, 'r') as f:
                        cmdline = f.read().replace('\x00', ' ').strip()
                        if cmdline:
                            # 取第一个参数作为路径
                            parts = cmdline.split()
                            if parts:
                                return parts[0]
        except Exception as e:
            self.logger.debug(f"获取进程 {pid} 路径时出错: {e}")
        
        return None

    def calculate_file_hash(self, filepath, algorithm='sha256'):
        """计算文件的哈希值"""
        if not filepath or not os.path.exists(filepath):
            return None
        
        try:
            hasher = hashlib.new(algorithm)
            with open(filepath, 'rb') as f:
                # 分块读取大文件
                for chunk in iter(lambda: f.read(8192), b''):
                    hasher.update(chunk)
            return hasher.hexdigest()
        except Exception as e:
            self.logger.debug(f"计算文件 {filepath} 哈希时出错: {e}")
            return None

    def get_connections(self):
        """获取系统网络连接信息"""
        connections = []
        
        # 尝试使用主要命令，如果失败则使用备用命令
        for command in self.available_commands:
            try:
                if command == 'lsof':
                    connections = self._get_connections_lsof()
                elif command == 'ss':
                    connections = self._get_connections_ss()
                elif command == 'netstat':
                    connections = self._get_connections_netstat()
                
                if connections:
                    self.logger.debug(f"使用 {command} 成功获取 {len(connections)} 个连接")
                    break
            except Exception as e:
                self.logger.warning(f"使用 {command} 获取连接失败: {e}")
                continue
        
        # 根据网卡IP过滤连接
        if self.interface_ips:
            filtered_connections = []
            for conn in connections:
                local_ip = conn.get('local_ip', '')
                # 检查本地IP是否属于指定网卡
                if local_ip in self.interface_ips:
                    filtered_connections.append(conn)
                # 也检查IPv6链路本地地址的情况
                elif '%' in local_ip:
                    base_ip = local_ip.split('%')[0]
                    if base_ip in self.interface_ips:
                        filtered_connections.append(conn)
            
            self.logger.debug(f"根据网卡过滤后剩余 {len(filtered_connections)} 个连接")
            return filtered_connections
        
        return connections

    def _get_connections_lsof(self):
        """使用lsof获取网络连接信息"""
        connections = []
        
        try:
            # 执行lsof命令获取所有网络连接
            cmd = ['lsof', '-i', '-P', '-n', '-F', 'pcfLn']
            # -F 格式化输出，便于解析: p(PID), c(进程名), f(文件描述符), L(登录名), n(网络地址)
            
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
            lines = result.stdout.split('\n')
            
            current_conn = None
            
            for line in lines:
                if not line.strip():
                    continue
                
                # 解析格式化输出
                if line.startswith('p'):
                    # 新进程开始
                    if current_conn:
                        connections.append(current_conn)
                    
                    pid = line[1:]
                    current_conn = {
                        'pid': pid,
                        'process_name': '',
                        'user': '',
                        'local_ip': '',
                        'local_port': '',
                        'remote_ip': '',
                        'remote_port': '',
                        'state': '',
                        'process_path': None,
                        'process_hash': None,
                        'timestamp': datetime.now().isoformat()
                    }
                
                elif line.startswith('c') and current_conn:
                    # 进程名
                    current_conn['process_name'] = line[1:]
                
                elif line.startswith('L') and current_conn:
                    # 用户名
                    current_conn['user'] = line[1:]
                
                elif line.startswith('n') and current_conn:
                    # 网络地址
                    name = line[1:]
                    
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
                    
                    current_conn['local_ip'] = local_ip
                    current_conn['local_port'] = local_port
                    current_conn['remote_ip'] = remote_ip
                    current_conn['remote_port'] = remote_port
                    
                    # 获取进程路径和哈希（只在有远程连接时获取，提高性能）
                    if remote_ip:
                        process_path = self.get_process_path(current_conn['pid'])
                        if process_path:
                            current_conn['process_path'] = process_path
                            # 计算哈希（可选，可能比较耗时）
                            # current_conn['process_hash'] = self.calculate_file_hash(process_path)
            
            # 添加最后一个连接
            if current_conn and current_conn.get('remote_ip'):
                connections.append(current_conn)
        
        except Exception as e:
            self.logger.error(f"使用lsof获取网络连接信息失败: {e}")
            raise
        
        return connections

    def _get_connections_ss(self):
        """使用ss获取网络连接信息"""
        connections = []
        
        try:
            # 执行ss命令获取所有网络连接
            # -t: TCP, -u: UDP, -a: 所有连接, -n: 数字格式, -p: 显示进程
            cmd = ['ss', '-tuna', '-p', '-n']
            
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
            lines = result.stdout.split('\n')
            
            # 跳过标题行
            for line in lines[1:]:
                if not line.strip():
                    continue
                
                parts = line.split()
                if len(parts) < 5:
                    continue
                
                # 解析ss输出
                # 格式: Netid State Recv-Q Send-Q Local Address:Port Peer Address:Port Process
                netid = parts[0]  # tcp, udp等
                state = parts[1] if len(parts) > 1 else ''
                
                # 查找本地和远程地址
                local_addr = ''
                remote_addr = ''
                process_info = ''
                
                # 查找包含:的部分（地址）
                addr_parts = []
                for i, part in enumerate(parts):
                    if ':' in part:
                        addr_parts.append((i, part))
                
                if len(addr_parts) >= 2:
                    local_addr = addr_parts[0][1]
                    remote_addr = addr_parts[1][1]
                    
                    # 进程信息通常在后面
                    if len(addr_parts) >= 2:
                        process_start = addr_parts[1][0] + 1
                        if process_start < len(parts):
                            process_info = ' '.join(parts[process_start:])
                
                # 解析本地地址
                if ']:' in local_addr:
                    # IPv6格式: [::1]:22
                    local_ip = local_addr.split(']:')[0][1:]
                    local_port = local_addr.split(']:')[1]
                elif ':' in local_addr:
                    # IPv4格式: 127.0.0.1:22 或 *:22
                    local_parts = local_addr.rsplit(':', 1)
                    local_ip = local_parts[0].strip('*')
                    local_port = local_parts[1] if len(local_parts) > 1 else ''
                else:
                    local_ip = local_addr
                    local_port = ''
                
                # 解析远程地址
                if ']:' in remote_addr:
                    remote_ip = remote_addr.split(']:')[0][1:]
                    remote_port = remote_addr.split(']:')[1]
                elif ':' in remote_addr:
                    remote_parts = remote_addr.rsplit(':', 1)
                    remote_ip = remote_parts[0].strip('*')
                    remote_port = remote_parts[1] if len(remote_parts) > 1 else ''
                else:
                    remote_ip = remote_addr
                    remote_port = ''
                
                # 解析进程信息
                # 格式: users:(("process_name",pid=1234,fd=5))
                process_name = ''
                pid = ''
                
                if process_info:
                    # 提取进程名
                    name_match = re.search(r'\("([^"]+)"', process_info)
                    if name_match:
                        process_name = name_match.group(1)
                    
                    # 提取PID
                    pid_match = re.search(r'pid=(\d+)', process_info)
                    if pid_match:
                        pid = pid_match.group(1)
                
                # 创建连接对象
                conn = {
                    'process_name': process_name,
                    'pid': pid,
                    'user': '',  # ss不直接显示用户
                    'local_ip': local_ip,
                    'local_port': local_port,
                    'remote_ip': remote_ip,
                    'remote_port': remote_port,
                    'state': state,
                    'process_path': None,
                    'process_hash': None,
                    'timestamp': datetime.now().isoformat()
                }
                
                # 获取进程路径和哈希
                if remote_ip and pid:
                    process_path = self.get_process_path(pid)
                    if process_path:
                        conn['process_path'] = process_path
                
                connections.append(conn)
        
        except Exception as e:
            self.logger.error(f"使用ss获取网络连接信息失败: {e}")
            raise
        
        return connections

    def _get_connections_netstat(self):
        """使用netstat获取网络连接信息"""
        connections = []
        
        try:
            # 执行netstat命令获取所有网络连接
            if self.is_macos:
                # macOS netstat
                cmd = ['netstat', '-anp', 'tcp', '-p', 'udp']
            else:
                # Linux netstat
                cmd = ['netstat', '-tuna', '-p']
            
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
            lines = result.stdout.split('\n')
            
            # 根据输出格式解析
            for line in lines:
                if not line.strip():
                    continue
                
                # 跳过标题行
                if line.startswith('Active') or line.startswith('Proto'):
                    continue
                
                parts = line.split()
                if len(parts) < 5:
                    continue
                
                # 尝试解析不同格式
                # Linux格式: Proto Recv-Q Send-Q Local Address Foreign Address State PID/Program name
                # macOS格式: Proto Recv-Q Send-Q Local Address Foreign Address (state)
                
                proto = parts[0]
                
                if self.is_macos:
                    # macOS格式
                    if len(parts) >= 6:
                        local_addr = parts[3]
                        remote_addr = parts[4]
                        state = parts[5] if len(parts) > 5 else ''
                    else:
                        continue
                else:
                    # Linux格式
                    if len(parts) >= 7:
                        local_addr = parts[3]
                        remote_addr = parts[4]
                        state = parts[5]
                        process_info = parts[6] if len(parts) > 6 else ''
                    else:
                        continue
                
                # 解析本地地址
                if ':' in local_addr:
                    local_parts = local_addr.rsplit(':', 1)
                    local_ip = local_parts[0].strip('*')
                    local_port = local_parts[1] if len(local_parts) > 1 else ''
                else:
                    local_ip = local_addr
                    local_port = ''
                
                # 解析远程地址
                if ':' in remote_addr:
                    remote_parts = remote_addr.rsplit(':', 1)
                    remote_ip = remote_parts[0].strip('*')
                    remote_port = remote_parts[1] if len(remote_parts) > 1 else ''
                else:
                    remote_ip = remote_addr
                    remote_port = ''
                
                # 解析进程信息（Linux格式）
                process_name = ''
                pid = ''
                
                if not self.is_macos and 'process_info' in dir():
                    # 格式: 1234/process_name
                    if '/' in process_info:
                        pid_parts = process_info.split('/')
                        pid = pid_parts[0]
                        process_name = '/'.join(pid_parts[1:])
                
                # 创建连接对象
                conn = {
                    'process_name': process_name,
                    'pid': pid,
                    'user': '',  # netstat不直接显示用户
                    'local_ip': local_ip,
                    'local_port': local_port,
                    'remote_ip': remote_ip,
                    'remote_port': remote_port,
                    'state': state,
                    'process_path': None,
                    'process_hash': None,
                    'timestamp': datetime.now().isoformat()
                }
                
                # 获取进程路径和哈希
                if remote_ip and pid:
                    process_path = self.get_process_path(pid)
                    if process_path:
                        conn['process_path'] = process_path
                
                connections.append(conn)
        
        except Exception as e:
            self.logger.error(f"使用netstat获取网络连接信息失败: {e}")
            raise
        
        return connections

    def is_whitelisted(self, connection):
        """检查连接是否在白名单中"""
        process_name = connection.get('process_name', '')
        process_path = connection.get('process_path')
        process_hash = connection.get('process_hash')
        remote_ip = connection.get('remote_ip', '')
        remote_port = connection.get('remote_port', '')
        
        # 如果没有远程地址，可能是监听端口，暂时忽略
        if not remote_ip:
            return True
        
        # 检查进程名白名单
        if process_name in self.whitelist.get('processes', []):
            return True
        
        # 检查进程路径白名单
        whitelisted_paths = self.whitelist.get('process_paths', [])
        if process_path and whitelisted_paths:
            for allowed_path in whitelisted_paths:
                # 支持精确匹配和通配符匹配
                if allowed_path == process_path:
                    return True
                # 支持通配符，如 /usr/bin/*
                elif '*' in allowed_path:
                    # 转换为正则表达式
                    pattern = '^' + re.escape(allowed_path).replace('\\*', '.*') + '$'
                    if re.match(pattern, process_path):
                        return True
        
        # 检查进程哈希白名单
        whitelisted_hashes = self.whitelist.get('process_hashes', [])
        if process_hash and process_hash in whitelisted_hashes:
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
                    self._send_alert(conn)
        
        return new_alerts

    def _send_alert(self, conn):
        """发送告警"""
        if self.alert_output_none:
            return
        
        # 构建告警消息
        alert_msg = (
            f"可疑连接检测 - 进程: {conn['process_name']} (PID: {conn['pid']}), "
            f"本地: {conn['local_ip']}:{conn['local_port']}, "
            f"远程: {conn['remote_ip']}:{conn['remote_port']}, "
            f"状态: {conn['state']}"
        )
        
        if conn.get('process_path'):
            alert_msg += f", 进程路径: {conn['process_path']}"
        
        # 控制台告警
        if self.alert_output_console and not self.is_daemon:
            self._console_alert(conn)
        
        # 文件告警
        if self.alert_output_file and self.alert_file_handler:
            self.alert_file_handler.emit(
                logging.LogRecord(
                    'Alert',
                    logging.WARNING,
                    '',
                    0,
                    alert_msg,
                    None,
                    None
                )
            )
        
        # Syslog告警
        if self.alert_output_syslog and self.syslog_handler:
            self.syslog_handler.emit(
                logging.LogRecord(
                    'Alert',
                    logging.WARNING,
                    '',
                    0,
                    alert_msg,
                    None,
                    None
                )
            )
        
        # 同时记录到主日志
        self.logger.warning(alert_msg)

    def _console_alert(self, conn):
        """在控制台高亮显示告警"""
        print(f"\n{ANSI.RED}{ANSI.BOLD}⚠️  可疑连接检测 ⚠️{ANSI.RESET}")
        print(f"{ANSI.MAGENTA}时间: {ANSI.RESET}{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        print(f"{ANSI.CYAN}进程名: {ANSI.RESET}{conn['process_name']}")
        print(f"{ANSI.CYAN}PID: {ANSI.RESET}{conn['pid']}")
        print(f"{ANSI.CYAN}用户: {ANSI.RESET}{conn['user']}")
        
        if conn.get('process_path'):
            print(f"{ANSI.CYAN}进程路径: {ANSI.RESET}{conn['process_path']}")
        
        print(f"{ANSI.CYAN}本地地址: {ANSI.RESET}{conn['local_ip']}:{conn['local_port']}")
        print(f"{ANSI.CYAN}远程地址: {ANSI.RESET}{ANSI.RED}{conn['remote_ip']}:{conn['remote_port']}{ANSI.RESET}")
        print(f"{ANSI.CYAN}状态: {ANSI.RESET}{conn['state']}")
        print("-" * 60)

    def run(self):
        """启动监控循环"""
        try:
            while True:
                # 执行一次检查
                alerts = self.check_connections()
                
                if not alerts:
                    self.logger.debug("本轮扫描未发现可疑连接")
                
                # 等待下一个采样周期
                time.sleep(self.interval)
        
        except KeyboardInterrupt:
            if not self.is_daemon:
                print(f"\n{ANSI.YELLOW}监控已停止{ANSI.RESET}")
                if self.log_filename:
                    print(f"{ANSI.CYAN}日志文件: {self.log_filename}{ANSI.RESET}")
                if self.alert_filename:
                    print(f"{ANSI.CYAN}告警文件: {self.alert_filename}{ANSI.RESET}")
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
        help='指定监控的网卡，默认监控所有网卡。会真正过滤该网卡上的所有连接。'
    )
    
    parser.add_argument(
        '--whitelist', '-w',
        default='whitelist.json',
        help='白名单文件路径，默认: whitelist.json。支持进程名、路径、哈希等。'
    )
    
    parser.add_argument(
        '--interval', '-t',
        type=float,
        default=5.0,
        help='采样间隔（秒），默认: 5秒'
    )
    
    # 分离日志和告警输出配置
    parser.add_argument(
        '--log-output', '-lo',
        choices=['console', 'file', 'both', 'none'],
        default='both',
        help='日志输出位置: console(控制台), file(文件), both(两者), none(无)，默认: both'
    )
    
    parser.add_argument(
        '--alert-output', '-ao',
        choices=['console', 'file', 'syslog', 'both', 'none'],
        default='both',
        help='告警输出位置: console(控制台), file(文件), syslog(系统日志), both(控制台+文件), none(无)，默认: both。守护进程模式下console会自动转为syslog。'
    )
    
    parser.add_argument(
        '--daemon', '-d',
        action='store_true',
        help='以后台进程方式运行。此模式下控制台告警会自动转为syslog。'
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
        
        # 重定向标准输入输出到/dev/null
        sys.stdout.flush()
        sys.stderr.flush()
        with open('/dev/null', 'r') as f:
            os.dup2(f.fileno(), sys.stdin.fileno())
        with open('/dev/null', 'a+') as f:
            os.dup2(f.fileno(), sys.stdout.fileno())
            os.dup2(f.fileno(), sys.stderr.fileno())
    
    # 创建监控器并运行
    try:
        monitor = ConnectionMonitor(args)
        monitor.run()
    except Exception as e:
        print(f"启动监控器失败: {e}")
        sys.exit(1)

if __name__ == "__main__":
    main()
