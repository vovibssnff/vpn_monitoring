#!/usr/bin/env python3

import os
import sys
import time
import yaml
import logging
import subprocess
import asyncio
import re
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Tuple
from dataclasses import dataclass, field
from collections import defaultdict

try:
    import paramiko
    from telegram import Bot
    from telegram.error import TelegramError
except ImportError as e:
    print(f"Missing required package: {e}")
    print("Please install requirements: pip install -r requirements.txt")
    sys.exit(1)


@dataclass
class ContainerStats:
    name: str
    cpu_percent: float
    memory_usage: int
    memory_limit: int
    network_rx: int
    network_tx: int
    timestamp: datetime = field(default_factory=datetime.now)
    
    @property
    def memory_percent(self) -> float:
        if self.memory_limit == 0:
            return 0.0
        return (self.memory_usage / self.memory_limit) * 100
    
    @property
    def total_network_bytes(self) -> int:
        return self.network_rx + self.network_tx


@dataclass
class ThroughputMetrics:
    container_name: str
    rx_rate: float
    tx_rate: float
    total_rate: float
    timestamp: datetime = field(default_factory=datetime.now)


@dataclass
class WireGuardPeer:
    public_key: str
    endpoint: Optional[str] = None
    allowed_ips: Optional[str] = None
    latest_handshake: Optional[datetime] = None
    handshake_age_seconds: Optional[float] = None
    transfer_rx: int = 0
    transfer_tx: int = 0
    transfer_total: int = 0
    
    @property
    def is_active(self) -> bool:
        if self.handshake_age_seconds is None:
            return False
        return self.handshake_age_seconds < 300


@dataclass
class WireGuardStatus:
    interface: str
    listening_port: Optional[int] = None
    public_key: Optional[str] = None
    peers: List[WireGuardPeer] = field(default_factory=list)
    active_peers_count: int = 0
    total_peers_count: int = 0
    timestamp: datetime = field(default_factory=datetime.now)
    
    @property
    def has_active_peers(self) -> bool:
        return self.active_peers_count > 0


class SSHMONITOR:
    
    def __init__(self, host: str, port: int, username: str, password: Optional[str] = None, key_file: Optional[str] = None):
        self.host = host
        self.port = port
        self.username = username
        self.password = password
        self.key_file = key_file
        self.client: Optional[paramiko.SSHClient] = None
        
    def connect(self) -> bool:
        try:
            self.client = paramiko.SSHClient()
            self.client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            
            if self.key_file:
                self.client.connect(
                    hostname=self.host,
                    port=self.port,
                    username=self.username,
                    key_filename=os.path.expanduser(self.key_file),
                    timeout=10
                )
            else:
                if not self.password:
                    self.password = os.getenv('VPN_SSH_PASSWORD')
                    if not self.password:
                        print("SSH password required. Set VPN_SSH_PASSWORD env var or provide in config.")
                        return False
                
                self.client.connect(
                    hostname=self.host,
                    port=self.port,
                    username=self.username,
                    password=self.password,
                    timeout=10
                )
            
            logging.info(f"SSH connection established to {self.host}:{self.port}")
            return True
        except Exception as e:
            logging.error(f"SSH connection failed: {e}")
            return False
    
    def disconnect(self):
        if self.client:
            self.client.close()
            self.client = None
    
    def execute_command(self, command: str) -> Tuple[str, str, int]:
        if not self.client:
            return "", "Not connected", 1
        
        try:
            stdin, stdout, stderr = self.client.exec_command(command, timeout=30)
            exit_status = stdout.channel.recv_exit_status()
            output = stdout.read().decode('utf-8')
            error = stderr.read().decode('utf-8')
            return output, error, exit_status
        except Exception as e:
            logging.error(f"Command execution failed: {e}")
            return "", str(e), 1
    
    def get_container_stats(self, container_names: List[str]) -> Dict[str, ContainerStats]:
        stats = {}
        
        cmd = 'docker stats --no-stream --format "{{.Name}}|{{.CPUPerc}}|{{.MemUsage}}|{{.NetIO}}" ' + ' '.join(container_names)
        output, error, code = self.execute_command(cmd)
        
        if code != 0:
            logging.error(f"Failed to get container stats: {error}")
            return stats
        
        for line in output.strip().split('\n'):
            if not line or '|' not in line:
                continue
            
            parts = line.split('|')
            if len(parts) < 4:
                continue
            
            name = parts[0].strip()
            if name not in container_names:
                continue
            
            try:
                cpu_str = parts[1].strip().rstrip('%')
                cpu_percent = float(cpu_str) if cpu_str else 0.0
                
                mem_str = parts[2].strip()
                mem_usage, mem_limit = self._parse_memory(mem_str)
                
                net_str = parts[3].strip()
                net_rx, net_tx = self._parse_network(net_str)
                
                stats[name] = ContainerStats(
                    name=name,
                    cpu_percent=cpu_percent,
                    memory_usage=mem_usage,
                    memory_limit=mem_limit,
                    network_rx=net_rx,
                    network_tx=net_tx
                )
            except (ValueError, IndexError) as e:
                logging.warning(f"Failed to parse stats for {name}: {e}")
                continue
        
        return stats
    
    def _parse_memory(self, mem_str: str) -> Tuple[int, int]:
        try:
            parts = mem_str.split('/')
            usage_str = parts[0].strip()
            limit_str = parts[1].strip() if len(parts) > 1 else "0"
            
            usage_bytes = self._parse_size(usage_str)
            limit_bytes = self._parse_size(limit_str)
            
            return usage_bytes, limit_bytes
        except:
            return 0, 0
    
    def _parse_network(self, net_str: str) -> Tuple[int, int]:
        try:
            parts = net_str.split('/')
            rx_str = parts[0].strip()
            tx_str = parts[1].strip() if len(parts) > 1 else "0"
            
            rx_bytes = self._parse_size(rx_str)
            tx_bytes = self._parse_size(tx_str)
            
            return rx_bytes, tx_bytes
        except:
            return 0, 0
    
    def _parse_size(self, size_str: str) -> int:
        size_str = size_str.strip().upper()
        
        multipliers = {
            'B': 1,
            'KB': 1024,
            'MB': 1024**2,
            'GB': 1024**3,
            'TB': 1024**4,
            'KIB': 1024,
            'MIB': 1024**2,
            'GIB': 1024**3,
            'TIB': 1024**4,
        }
        
        for unit, multiplier in multipliers.items():
            if size_str.endswith(unit):
                number_str = size_str[:-len(unit)]
                try:
                    return int(float(number_str) * multiplier)
                except ValueError:
                    return 0
        
        try:
            return int(float(size_str))
        except ValueError:
            return 0
    
    def check_container_status(self, container_name: str) -> bool:
        cmd = f'docker ps --filter "name={container_name}" --format "{{{{.Status}}}}"'
        output, error, code = self.execute_command(cmd)
        
        if code != 0 or not output.strip():
            return False
        
        status = output.strip().lower()
        return 'up' in status or 'running' in status
    
    def check_port_connectivity(self, host: str, port: int, protocol: str = 'tcp') -> bool:
        if protocol.lower() == 'tcp':
            cmd = f'timeout 5 bash -c "</dev/tcp/{host}/{port}" 2>/dev/null && echo "open" || echo "closed"'
        else:
            cmd = f'timeout 5 nc -u -z {host} {port} 2>/dev/null && echo "open" || echo "closed"'
        
        output, error, code = self.execute_command(cmd)
        return 'open' in output.lower()
    
    def get_wireguard_status(self, container_name: str) -> Optional[WireGuardStatus]:
        cmd = f'docker exec {container_name} wg show 2>/dev/null'
        output, error, code = self.execute_command(cmd)
        
        if code != 0 or not output.strip():
            logging.warning(f"Failed to get WireGuard status from {container_name}: {error}")
            return None
        
        return self._parse_wg_show(output)
    
    def _parse_wg_show(self, output: str) -> WireGuardStatus:
        lines = output.strip().split('\n')
        status = WireGuardStatus(interface="", peers=[])
        current_peer: Optional[WireGuardPeer] = None
        
        for line in lines:
            line = line.strip()
            if not line:
                if current_peer:
                    status.peers.append(current_peer)
                    current_peer = None
                continue
            
            if line.startswith('interface:'):
                status.interface = line.split(':', 1)[1].strip()
            
            elif line.startswith('listening port:'):
                try:
                    status.listening_port = int(line.split(':', 1)[1].strip())
                except ValueError:
                    pass
            
            elif line.startswith('public key:'):
                status.public_key = line.split(':', 1)[1].strip()
            
            elif line.startswith('peer:'):
                if current_peer:
                    status.peers.append(current_peer)
                current_peer = WireGuardPeer(public_key=line.split(':', 1)[1].strip())
            
            elif current_peer:
                if line.startswith('endpoint:'):
                    current_peer.endpoint = line.split(':', 1)[1].strip()
                elif line.startswith('allowed ips:'):
                    current_peer.allowed_ips = line.split(':', 1)[1].strip()
                elif line.startswith('latest handshake:'):
                    handshake_str = line.split(':', 1)[1].strip()
                    current_peer.latest_handshake, current_peer.handshake_age_seconds = \
                        self._parse_handshake_time(handshake_str)
                elif line.startswith('transfer:'):
                    rx, tx = self._parse_transfer(line.split(':', 1)[1].strip())
                    current_peer.transfer_rx = rx
                    current_peer.transfer_tx = tx
                    current_peer.transfer_total = rx + tx
        
        if current_peer:
            status.peers.append(current_peer)
        
        status.total_peers_count = len(status.peers)
        status.active_peers_count = sum(1 for p in status.peers if p.is_active)
        
        return status
    
    def _parse_handshake_time(self, handshake_str: str) -> Tuple[Optional[datetime], Optional[float]]:
        if not handshake_str or 'ago' not in handshake_str:
            return None, None
        
        time_str = handshake_str.replace('ago', '').strip()
        now = datetime.now()
        
        seconds_match = re.search(r'(\d+)\s*second', time_str)
        minutes_match = re.search(r'(\d+)\s*minute', time_str)
        hours_match = re.search(r'(\d+)\s*hour', time_str)
        days_match = re.search(r'(\d+)\s*day', time_str)
        
        total_seconds = 0
        if days_match:
            total_seconds += int(days_match.group(1)) * 86400
        if hours_match:
            total_seconds += int(hours_match.group(1)) * 3600
        if minutes_match:
            total_seconds += int(minutes_match.group(1)) * 60
        if seconds_match:
            total_seconds += int(seconds_match.group(1))
        
        handshake_time = now - timedelta(seconds=total_seconds)
        return handshake_time, float(total_seconds)
    
    def _parse_transfer(self, transfer_str: str) -> Tuple[int, int]:
        rx = 0
        tx = 0
        
        rx_match = re.search(r'([\d.]+)\s*([KMGT]?i?B)\s*received', transfer_str, re.IGNORECASE)
        if rx_match:
            rx = self._parse_size(f"{rx_match.group(1)}{rx_match.group(2)}")
        
        tx_match = re.search(r'([\d.]+)\s*([KMGT]?i?B)\s*sent', transfer_str, re.IGNORECASE)
        if tx_match:
            tx = self._parse_size(f"{tx_match.group(1)}{tx_match.group(2)}")
        
        return rx, tx
    
    def check_xray_status(self, container_name: str) -> Tuple[bool, Optional[str]]:
        cmd = f'docker exec {container_name} xray version 2>/dev/null | head -1'
        output, error, code = self.execute_command(cmd)
        
        if code == 0 and output.strip():
            return True, output.strip()
        return False, None
    
    def check_shadowsocks_status(self, container_name: str) -> bool:
        return self.check_container_status(container_name)


class TelegramAlerter:
    
    def __init__(self, bot_token: str, chat_id: str):
        self.bot_token = bot_token
        self.chat_id = chat_id
        self.bot: Optional[Bot] = None
        self.last_alerts: Dict[str, datetime] = {}
        
        if bot_token:
            try:
                self.bot = Bot(token=bot_token)
            except Exception as e:
                logging.error(f"Failed to initialize Telegram bot: {e}")
    
    async def _send_alert_async(self, message: str, alert_type: str) -> bool:
        try:
            prefix_map = {
                "critical": "[CRITICAL]",
                "warning": "[WARNING]",
                "info": "[INFO]",
                "success": "[SUCCESS]"
            }
            prefix = prefix_map.get(alert_type, "[ALERT]")
            
            formatted_message = f"{prefix} *VPN Monitor Alert*\n\n{message}"
            await self.bot.send_message(
                chat_id=self.chat_id,
                text=formatted_message,
                parse_mode='Markdown'
            )
            return True
        except TelegramError as e:
            logging.error(f"Failed to send Telegram alert: {e}")
            return False
    
    def send_alert(self, message: str, alert_type: str = "info", cooldown: int = 600) -> bool:
        if not self.bot or not self.bot_token:
            logging.warning("Telegram bot not configured")
            return False
        
        now = datetime.now()
        if alert_type in self.last_alerts:
            time_since_last = (now - self.last_alerts[alert_type]).total_seconds()
            if time_since_last < cooldown:
                logging.debug(f"Alert {alert_type} in cooldown ({int(cooldown - time_since_last)}s remaining)")
                return False
        
        try:
            try:
                asyncio.get_running_loop()
                import threading
                result_container = {'result': False}
                
                def run_async():
                    new_loop = asyncio.new_event_loop()
                    asyncio.set_event_loop(new_loop)
                    try:
                        result_container['result'] = new_loop.run_until_complete(
                            self._send_alert_async(message, alert_type)
                        )
                    finally:
                        new_loop.close()
                
                thread = threading.Thread(target=run_async)
                thread.start()
                thread.join(timeout=10)
                result = result_container['result']
            except RuntimeError:
                result = asyncio.run(self._send_alert_async(message, alert_type))
            
            if result:
                self.last_alerts[alert_type] = now
                logging.info(f"Alert sent: {alert_type}")
            return result
        except Exception as e:
            logging.error(f"Failed to send Telegram alert: {e}")
            return False


class VPNMonitor:
    
    def __init__(self, config_path: str = "config.yaml"):
        self.config = self._load_config(config_path)
        self.setup_logging()
        
        ssh_config = self.config.get('ssh', {})
        self.ssh = SSHMONITOR(
            host=ssh_config.get('host'),
            port=ssh_config.get('port', 22),
            username=ssh_config.get('username', 'root'),
            password=ssh_config.get('password'),
            key_file=ssh_config.get('key_file')
        )
        
        telegram_config = self.config.get('telegram', {})
        self.alerter = TelegramAlerter(
            bot_token=telegram_config.get('bot_token', ''),
            chat_id=telegram_config.get('chat_id', '')
        )
        
        self.containers_config = self.config.get('containers', [])
        self.containers = [c['name'] for c in self.containers_config]
        self.thresholds = self.config.get('thresholds', {})
        self.monitoring_config = self.config.get('monitoring', {})
        
        self.previous_stats: Dict[str, ContainerStats] = {}
        self.low_throughput_start: Dict[str, datetime] = {}
        self.previous_wg_status: Dict[str, WireGuardStatus] = {}
        self.alert_cooldown = self.thresholds.get('alert_cooldown', 600)
        
        self.wg_handshake_threshold = self.thresholds.get('wireguard_handshake_threshold_seconds', 300)
        self.wg_min_active_peers = self.thresholds.get('wireguard_min_active_peers', 1)
    
    def _load_config(self, config_path: str) -> dict:
        if not os.path.exists(config_path):
            logging.warning(f"Config file {config_path} not found, using defaults")
            return {}
        
        with open(config_path, 'r') as f:
            return yaml.safe_load(f)
    
    def setup_logging(self):
        log_config = self.config.get('logging', {})
        level = getattr(logging, log_config.get('level', 'INFO').upper())
        log_file = log_config.get('file', 'vpn_monitor.log')
        
        logging.basicConfig(
            level=level,
            format='%(asctime)s - %(name)s - %(levelname)s - %(message)s',
            handlers=[
                logging.FileHandler(log_file),
                logging.StreamHandler(sys.stdout)
            ]
        )
    
    def calculate_throughput(self, current: ContainerStats, previous: Optional[ContainerStats], interval: float) -> Optional[ThroughputMetrics]:
        if not previous:
            return None
        
        time_diff = (current.timestamp - previous.timestamp).total_seconds()
        if time_diff <= 0:
            time_diff = interval
        
        rx_diff = current.network_rx - previous.network_rx
        tx_diff = current.network_tx - previous.network_tx
        
        rx_rate = rx_diff / time_diff
        tx_rate = tx_diff / time_diff
        total_rate = (rx_diff + tx_diff) / time_diff
        
        return ThroughputMetrics(
            container_name=current.name,
            rx_rate=rx_rate,
            tx_rate=tx_rate,
            total_rate=total_rate
        )
    
    def check_throughput_alerts(self, throughput: ThroughputMetrics):
        min_throughput = self.thresholds.get('min_throughput', 1024)
        check_duration = self.thresholds.get('throughput_check_duration', 300)
        
        if throughput.total_rate < min_throughput:
            container_name = throughput.container_name
            
            if container_name not in self.low_throughput_start:
                self.low_throughput_start[container_name] = datetime.now()
            
            duration = (datetime.now() - self.low_throughput_start[container_name]).total_seconds()
            
            if duration >= check_duration:
                rate_mbps = throughput.total_rate / (1024 * 1024)
                message = (
                    f"*Low Throughput Alert*\n\n"
                    f"Container: `{container_name}`\n"
                    f"Current Rate: {rate_mbps:.2f} MB/s\n"
                    f"Threshold: {min_throughput / 1024:.2f} KB/s\n"
                    f"Duration: {int(duration)}s"
                )
                self.alerter.send_alert(message, "warning", self.alert_cooldown)
        else:
            if throughput.container_name in self.low_throughput_start:
                del self.low_throughput_start[throughput.container_name]
    
    def check_container_health(self, stats: ContainerStats):
        issues = []
        
        max_cpu = self.thresholds.get('max_cpu_percent', 80.0)
        if stats.cpu_percent > max_cpu:
            issues.append(f"High CPU: {stats.cpu_percent:.1f}% (threshold: {max_cpu}%)")
        
        max_mem = self.thresholds.get('max_memory_percent', 90.0)
        if stats.memory_percent > max_mem:
            issues.append(f"High Memory: {stats.memory_percent:.1f}% (threshold: {max_mem}%)")
        
        if issues:
            message = (
                f"*Container Health Alert*\n\n"
                f"Container: `{stats.name}`\n"
                + "\n".join(f"• {issue}" for issue in issues)
            )
            self.alerter.send_alert(message, "warning", self.alert_cooldown)
    
    def check_container_status(self):
        for container_name in self.containers:
            is_running = self.ssh.check_container_status(container_name)
            
            if not is_running:
                message = (
                    f"*Container Down Alert*\n\n"
                    f"Container: `{container_name}`\n"
                    f"Status: Not Running\n"
                    f"Time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}"
                )
                self.alerter.send_alert(message, "critical", self.alert_cooldown)
    
    def monitor_wireguard(self, container_name: str):
        wg_status = self.ssh.get_wireguard_status(container_name)
        
        if not wg_status:
            message = (
                f"*WireGuard Status Error*\n\n"
                f"Container: `{container_name}`\n"
                f"Failed to retrieve WireGuard status\n"
                f"Time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}"
            )
            self.alerter.send_alert(message, "warning", self.alert_cooldown)
            return
        
        if wg_status.total_peers_count > 0 and wg_status.active_peers_count == 0:
            message = (
                f"*WireGuard No Active Peers*\n\n"
                f"Container: `{container_name}`\n"
                f"Total Peers: {wg_status.total_peers_count}\n"
                f"Active Peers: 0\n"
                f"All handshakes are stale (> {self.wg_handshake_threshold}s)\n"
                f"Time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}"
            )
            self.alerter.send_alert(message, "critical", self.alert_cooldown)
        
        elif wg_status.active_peers_count < self.wg_min_active_peers and wg_status.total_peers_count >= self.wg_min_active_peers:
            message = (
                f"*WireGuard Low Active Peers*\n\n"
                f"Container: `{container_name}`\n"
                f"Total Peers: {wg_status.total_peers_count}\n"
                f"Active Peers: {wg_status.active_peers_count}\n"
                f"Threshold: {self.wg_min_active_peers}\n"
                f"Time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}"
            )
            self.alerter.send_alert(message, "warning", self.alert_cooldown)
        
        stale_peers = [p for p in wg_status.peers if p.handshake_age_seconds and p.handshake_age_seconds > self.wg_handshake_threshold]
        if stale_peers:
            stale_count = len(stale_peers)
            if stale_count == wg_status.total_peers_count:
                pass
            elif stale_count > 0:
                logging.info(f"{container_name}: {stale_count} peers with stale handshakes")
        
        logging.info(
            f"{container_name} WireGuard: {wg_status.active_peers_count}/{wg_status.total_peers_count} active peers, "
            f"interface: {wg_status.interface}"
        )
        
        self.previous_wg_status[container_name] = wg_status
    
    def monitor_xray(self, container_name: str):
        is_running, version = self.ssh.check_xray_status(container_name)
        
        if not is_running:
            message = (
                f"*Xray Service Error*\n\n"
                f"Container: `{container_name}`\n"
                f"Xray service is not responding\n"
                f"Time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}"
            )
            self.alerter.send_alert(message, "critical", self.alert_cooldown)
        else:
            logging.debug(f"{container_name} Xray: Running ({version})")
    
    def monitor_shadowsocks(self, container_name: str):
        is_running = self.ssh.check_shadowsocks_status(container_name)
        
        if not is_running:
            message = (
                f"*Shadowsocks Service Error*\n\n"
                f"Container: `{container_name}`\n"
                f"Service is not running\n"
                f"Time: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}"
            )
            self.alerter.send_alert(message, "critical", self.alert_cooldown)
        else:
            logging.debug(f"{container_name} Shadowsocks: Running")
    
    def monitor_cycle(self):
        logging.info("Starting monitoring cycle")
        
        self.check_container_status()
        
        for container_config in self.containers_config:
            container_name = container_config['name']
            container_type = container_config.get('type', '').lower()
            
            if container_type == 'wireguard':
                self.monitor_wireguard(container_name)
            elif container_type in ['vless', 'xray']:
                self.monitor_xray(container_name)
            elif container_type == 'shadowsocks':
                self.monitor_shadowsocks(container_name)
        
        current_stats = self.ssh.get_container_stats(self.containers)
        
        if current_stats:
            interval = self.monitoring_config.get('throughput_interval', 120)
            
            for container_name, stats in current_stats.items():
                self.check_container_health(stats)
                
                if container_name in self.previous_stats:
                    throughput = self.calculate_throughput(
                        stats,
                        self.previous_stats[container_name],
                        interval
                    )
                    
                    if throughput:
                        logging.debug(
                            f"{container_name} (Docker stats): "
                            f"RX={throughput.rx_rate/1024:.2f} KB/s, "
                            f"TX={throughput.tx_rate/1024:.2f} KB/s, "
                            f"Total={throughput.total_rate/1024:.2f} KB/s"
                        )
                        self.check_throughput_alerts(throughput)
            
            self.previous_stats = current_stats
        else:
            logging.warning("No container stats retrieved (Docker stats unavailable)")
    
    def run(self):
        logging.info("Starting VPN Monitor")
        
        if not self.ssh.connect():
            logging.error("Failed to establish SSH connection")
            return
        
        try:
            self.alerter.send_alert(
                f"VPN Monitor started\nMonitoring containers: {', '.join(self.containers)}",
                "info",
                0
            )
            
            check_interval = self.monitoring_config.get('check_interval', 60)
            health_interval = self.monitoring_config.get('health_check_interval', 300)
            last_health_check = datetime.now()
            
            while True:
                try:
                    self.monitor_cycle()
                    
                    if (datetime.now() - last_health_check).total_seconds() >= health_interval:
                        self.check_container_status()
                        last_health_check = datetime.now()
                    
                    time.sleep(check_interval)
                    
                except KeyboardInterrupt:
                    logging.info("Monitoring stopped by user")
                    break
                except Exception as e:
                    logging.error(f"Error in monitoring cycle: {e}", exc_info=True)
                    time.sleep(check_interval)
        
        finally:
            self.ssh.disconnect()
            self.alerter.send_alert("VPN Monitor stopped", "info", 0)


def main():
    config_file = os.getenv('VPN_CONFIG', 'config.yaml')
    
    if not os.path.exists(config_file):
        print(f"Config file {config_file} not found!")
        print(f"Please copy config.yaml.example to {config_file} and configure it.")
        sys.exit(1)
    
    monitor = VPNMonitor(config_file)
    monitor.run()


if __name__ == "__main__":
    main()
