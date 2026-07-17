import os
import sys
import tempfile
import json
import traceback
import socket
import threading
import ipaddress
import time

# 将项目中的scapy源码加入Python路径
sys.path.insert(0, os.path.join(os.path.dirname(__file__), 'scapy'))

from flask import Flask, request, jsonify, send_from_directory
from flask_cors import CORS

from scapy.all import rdpcap, get_if_list, conf
from scapy.layers.inet import IP, TCP, UDP, ICMP
from scapy.layers.l2 import Ether, ARP
from scapy.layers.inet6 import IPv6
from scapy.packet import Raw
from scapy.sendrecv import sendp, sr1, send
from scapy.arch import get_if_hwaddr
from scapy.layers.l2 import getmacbyip

app = Flask(__name__, static_folder='static', static_url_path='/static')
CORS(app)

# 全局数据包存储
packets_store = []

# ─────────────────────────────────────────────
# MITM SOCKS5 代理状态与数据模型
# ─────────────────────────────────────────────

proxy_state_lock = threading.RLock()
proxy_state = {
    'running': False,
    'server_socket': None,
    'listen_thread': None,
    'bind_host': '0.0.0.0',
    'port': 1080,
}

proxy_next_ids = {
    'rule': 1,
    'flow': 1,
    'segment': 1,
}

proxy_rules = []   # list of dict
proxy_flows = {}   # flow_id -> Flow
proxy_segments = {}  # segment_id -> Segment


class Flow:
    """一个 SOCKS5 代理连接（TCP 或 UDP）"""
    def __init__(self, flow_id, client_addr, dst_ip, dst_port, protocol):
        self.id = flow_id
        self.client_addr = client_addr
        self.dst_ip = dst_ip
        self.dst_port = dst_port
        self.protocol = protocol
        self.state = 'ACTIVE'
        self.created_at = time.time()
        self.updated_at = time.time()
        # TCP
        self.client_sock = None
        self.server_sock = None
        # UDP
        self.udp_relay_sock = None
        self.udp_client_addr = None
        # segment_id -> threading.Event
        self.pending_events = {}

    def to_dict(self, with_counts=False):
        d = {
            'id': self.id,
            'client_addr': self.client_addr,
            'dst_ip': self.dst_ip,
            'dst_port': self.dst_port,
            'protocol': self.protocol,
            'state': self.state,
            'created_at': self.created_at,
            'updated_at': self.updated_at,
        }
        if with_counts:
            counts = {'PENDING': 0, 'FORWARDED': 0, 'DROPPED': 0, 'MODIFIED': 0}
            for seg in proxy_segments.values():
                if seg.flow_id == self.id and seg.state in counts:
                    counts[seg.state] += 1
            d.update({
                'pending_count': counts['PENDING'],
                'forwarded_count': counts['FORWARDED'],
                'dropped_count': counts['DROPPED'],
                'modified_count': counts['MODIFIED'],
            })
        return d


class Segment:
    """被拦截的一段数据（C2S 或 S2C）"""
    def __init__(self, segment_id, flow_id, direction, payload, metadata):
        self.id = segment_id
        self.flow_id = flow_id
        self.direction = direction  # 'C2S' or 'S2C'
        self.original_payload = payload
        self.modified_payload = None
        self.state = 'PENDING'
        self.created_at = time.time()
        self.decided_at = None
        self.metadata = metadata

    def to_dict(self, detail=False):
        d = {
            'id': self.id,
            'flow_id': self.flow_id,
            'direction': self.direction,
            'state': self.state,
            'created_at': self.created_at,
            'payload_length': len(self.original_payload),
            'payload_preview_hex': self.original_payload[:32].hex(),
        }
        if detail:
            d.update({
                'decided_at': self.decided_at,
                'payload_hex': self.original_payload.hex(),
                'modified_payload_hex': self.modified_payload.hex() if self.modified_payload else None,
                'metadata': self.metadata,
            })
        return d


def _proxy_next_id(key):
    with proxy_state_lock:
        nid = proxy_next_ids[key]
        proxy_next_ids[key] += 1
        return nid


def _ip_match(rule_ip, target_ip):
    """支持精确匹配、CIDR 或空（任意）"""
    if not rule_ip:
        return True
    try:
        if '/' in rule_ip:
            return ipaddress.ip_address(target_ip) in ipaddress.ip_network(rule_ip, strict=False)
        return rule_ip == target_ip
    except Exception:
        return rule_ip == target_ip


def _match_rule(flow, direction='C2S'):
    """按顺序匹配第一条启用的规则，未命中返回 None"""
    with proxy_state_lock:
        for rule in proxy_rules:
            if not rule.get('enabled', True):
                continue
            proto = rule.get('protocol', 'ANY')
            if proto != 'ANY' and proto != flow.protocol:
                continue
            if not _ip_match(rule.get('target_ip'), flow.dst_ip):
                continue
            port = rule.get('target_port')
            if port is not None and port != flow.dst_port:
                continue
            if direction == 'S2C' and not rule.get('intercept_response', False):
                continue
            return rule
    return None


# ─────────────────────────────────────────────
# SOCKS5 协议辅助函数
# ─────────────────────────────────────────────

def _recv_exact(sock, n, timeout=5):
    """从 socket 精确读取 n 字节"""
    sock.settimeout(timeout)
    data = b''
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        if not chunk:
            raise ConnectionError('连接关闭')
        data += chunk
    return data


def _socks5_parse_request(sock):
    """
    解析 SOCKS5 请求，返回 (cmd, dst_ip, dst_port) 或抛出异常。
    仅支持 IPv4(0x01) 和域名(0x03)。
    """
    # greeting: VER NMETHODS METHODS
    header = _recv_exact(sock, 2)
    ver, nmethods = header[0], header[1]
    if ver != 0x05:
        raise ValueError(f'不支持的 SOCKS 版本: {ver}')
    _recv_exact(sock, nmethods)
    # 选择无验证 0x00
    sock.sendall(b'\x05\x00')

    # request: VER CMD RSV ATYP DST.ADDR DST.PORT
    req_header = _recv_exact(sock, 4)
    _, cmd, _, atyp = req_header
    if atyp == 0x01:  # IPv4
        addr_bytes = _recv_exact(sock, 4)
        dst_ip = socket.inet_ntoa(addr_bytes)
    elif atyp == 0x03:  # 域名
        domain_len = _recv_exact(sock, 1)[0]
        domain = _recv_exact(sock, domain_len).decode('utf-8', errors='replace')
        dst_ip = socket.getaddrinfo(domain, None, socket.AF_INET)[0][4][0]
    elif atyp == 0x04:  # IPv6
        addr_bytes = _recv_exact(sock, 16)
        dst_ip = socket.inet_ntop(socket.AF_INET6, addr_bytes)
    else:
        raise ValueError(f'不支持的地址类型: {atyp}')

    port_bytes = _recv_exact(sock, 2)
    dst_port = (port_bytes[0] << 8) | port_bytes[1]
    return cmd, dst_ip, dst_port


def _socks5_reply(sock, bind_addr, bind_port, success=True, reply_code=None):
    """发送 SOCKS5 回复报文"""
    if reply_code is None:
        reply_code = 0x00 if success else 0x01
    try:
        bind_ip = socket.inet_aton(bind_addr)
        atyp = 0x01
    except OSError:
        bind_ip = b'\x00\x00\x00\x00'
        atyp = 0x01
    port_hi = (bind_port >> 8) & 0xff
    port_lo = bind_port & 0xff
    sock.sendall(bytes([0x05, reply_code, 0x00, atyp]) + bind_ip + bytes([port_hi, port_lo]))


# ─────────────────────────────────────────────
# Segment / Flow 操作辅助函数
# ─────────────────────────────────────────────

def _create_segment(flow, direction, payload, src_ip='', src_port=0):
    """创建 Segment；若命中 INTERCEPT 规则返回 (segment, event)，否则返回 None"""
    rule = _match_rule(flow, direction)
    if rule is None:
        return None
    action = rule.get('action', 'INTERCEPT')
    if action == 'DROP':
        return 'DROP'
    if action != 'INTERCEPT':
        return None

    seg_id = _proxy_next_id('segment')
    metadata = {
        'src_ip': src_ip or flow.client_addr[0],
        'src_port': src_port or flow.client_addr[1],
        'dst_ip': flow.dst_ip,
        'dst_port': flow.dst_port,
        'protocol': flow.protocol,
    }
    seg = Segment(seg_id, flow.id, direction, payload, metadata)
    event = threading.Event()
    with proxy_state_lock:
        proxy_segments[seg_id] = seg
        flow.pending_events[seg_id] = event
        flow.updated_at = time.time()
    return seg, event


def _forward_or_drop_segment(seg_id, action, payload_hex=None):
    """前端决定 Segment 的命运，返回 segment 对象"""
    with proxy_state_lock:
        seg = proxy_segments.get(seg_id)
        if seg is None:
            raise ValueError(f'Segment {seg_id} 不存在')
        if seg.state != 'PENDING':
            raise ValueError(f'Segment {seg_id} 已被处理')

        if action == 'drop':
            seg.state = 'DROPPED'
        elif action == 'modify':
            seg.modified_payload = bytes.fromhex(payload_hex) if payload_hex else b''
            seg.state = 'MODIFIED'
        else:
            seg.state = 'FORWARDED'
        seg.decided_at = time.time()

        flow = proxy_flows.get(seg.flow_id)
        event = flow.pending_events.pop(seg_id, None) if flow else None
        if flow:
            flow.updated_at = time.time()

    if event:
        event.set()
    return seg


def _relay_one_direction(src_sock, dst_sock, flow, direction, src_ip='', src_port=0, chunk_size=4096):
    """单向 relay，支持拦截/修改/丢弃"""
    try:
        while True:
            data = src_sock.recv(chunk_size)
            if not data:
                break

            seg_info = _create_segment(flow, direction, data, src_ip, src_port)
            if seg_info == 'DROP':
                # 丢弃这一段，继续读下一段
                continue
            if isinstance(seg_info, tuple):
                seg, event = seg_info
                event.wait(timeout=300)
                with proxy_state_lock:
                    if seg.state == 'DROPPED':
                        continue
                    out_data = seg.modified_payload if seg.state == 'MODIFIED' else seg.original_payload
            else:
                out_data = data

            if out_data:
                dst_sock.sendall(out_data)
    except (ConnectionError, OSError):
        pass
    except Exception:
        pass


# ─────────────────────────────────────────────
# TCP CONNECT 处理
# ─────────────────────────────────────────────

def _handle_socks5_tcp_client(client_sock, client_addr, dst_ip, dst_port):
    server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server_sock.settimeout(10)
    try:
        server_sock.connect((dst_ip, dst_port))
    except Exception:
        _socks5_reply(client_sock, '0.0.0.0', 0, success=False, reply_code=0x05)
        client_sock.close()
        return

    flow_id = _proxy_next_id('flow')
    flow = Flow(flow_id, client_addr, dst_ip, dst_port, 'TCP')
    flow.client_sock = client_sock
    flow.server_sock = server_sock
    with proxy_state_lock:
        proxy_flows[flow_id] = flow

    local_addr = server_sock.getsockname()
    _socks5_reply(client_sock, local_addr[0], local_addr[1], success=True)

    t1 = threading.Thread(target=_relay_one_direction,
                          args=(client_sock, server_sock, flow, 'C2S', client_addr[0], client_addr[1]),
                          daemon=True)
    t2 = threading.Thread(target=_relay_one_direction,
                          args=(server_sock, client_sock, flow, 'S2C', dst_ip, dst_port),
                          daemon=True)
    t1.start()
    t2.start()
    t1.join()
    t2.join()

    with proxy_state_lock:
        flow.state = 'CLOSED'
        flow.updated_at = time.time()
    try:
        client_sock.close()
    except Exception:
        pass
    try:
        server_sock.close()
    except Exception:
        pass


# ─────────────────────────────────────────────
# UDP ASSOCIATE 处理（RFC 1928 UDP relay）
# ─────────────────────────────────────────────

def _handle_socks5_udp_client(client_sock, client_addr, dst_ip, dst_port):
    udp_relay = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp_relay.bind(('0.0.0.0', 0))
    relay_addr = udp_relay.getsockname()

    flow_id = _proxy_next_id('flow')
    flow = Flow(flow_id, client_addr, dst_ip, dst_port, 'UDP')
    flow.udp_relay_sock = udp_relay
    flow.udp_client_addr = None
    with proxy_state_lock:
        proxy_flows[flow_id] = flow

    _socks5_reply(client_sock, relay_addr[0], relay_addr[1], success=True)

    udp_relay.settimeout(1.0)
    client_alive = True

    while client_alive:
        try:
            data, addr = udp_relay.recvfrom(65535)
        except socket.timeout:
            try:
                client_sock.settimeout(0)
                if client_sock.recv(1) == b'':
                    client_alive = False
                client_sock.setblocking(True)
            except BlockingIOError:
                client_sock.setblocking(True)
                continue
            except Exception:
                client_alive = False
            continue
        except Exception:
            break

        if flow.udp_client_addr is None or addr == flow.udp_client_addr:
            if len(data) < 10:
                continue
            frag = data[2]
            atyp = data[3]
            if frag != 0x00:
                continue
            if atyp == 0x01:
                target_ip = socket.inet_ntoa(data[4:8])
                target_port = (data[8] << 8) | data[9]
                payload = data[10:]
                direction = 'C2S'
            elif atyp == 0x03:
                dlen = data[4]
                domain = data[5:5+dlen].decode('utf-8', errors='replace')
                target_ip = socket.getaddrinfo(domain, None, socket.AF_INET)[0][4][0]
                target_port = (data[5+dlen] << 8) | data[6+dlen]
                payload = data[7+dlen:]
                direction = 'C2S'
            else:
                continue
        else:
            target_ip = flow.dst_ip
            target_port = flow.dst_port
            payload = data
            direction = 'S2C'

        seg_info = _create_segment(flow, direction, payload,
                                   src_ip=client_addr[0], src_port=client_addr[1])
        if seg_info == 'DROP':
            continue
        if isinstance(seg_info, tuple):
            seg, event = seg_info
            event.wait(timeout=300)
            with proxy_state_lock:
                if seg.state == 'DROPPED':
                    continue
                out_payload = seg.modified_payload if seg.state == 'MODIFIED' else seg.original_payload
        else:
            out_payload = payload

        if direction == 'C2S':
            udp_relay.sendto(out_payload, (target_ip, target_port))
            if flow.udp_client_addr is None:
                flow.udp_client_addr = addr
        else:
            if flow.udp_client_addr:
                header = b'\x00\x00\x00\x01' + socket.inet_aton(target_ip) + bytes([(target_port >> 8) & 0xff, target_port & 0xff])
                udp_relay.sendto(header + out_payload, flow.udp_client_addr)

    with proxy_state_lock:
        flow.state = 'CLOSED'
        flow.updated_at = time.time()
    try:
        udp_relay.close()
    except Exception:
        pass
    try:
        client_sock.close()
    except Exception:
        pass


def _proxy_accept_loop(server_socket):
    """代理 accept 循环"""
    while True:
        try:
            server_socket.settimeout(1.0)
            client_sock, client_addr = server_socket.accept()
        except socket.timeout:
            with proxy_state_lock:
                if proxy_state['server_socket'] is not server_socket:
                    break
            continue
        except OSError:
            break
        except Exception:
            break

        with proxy_state_lock:
            if proxy_state['server_socket'] is not server_socket:
                try:
                    client_sock.close()
                except Exception:
                    pass
                break

        handler = threading.Thread(target=_handle_socks5_client,
                                   args=(client_sock, client_addr),
                                   daemon=True)
        handler.start()


def _handle_socks5_client(client_sock, client_addr):
    """统一处理 SOCKS5 客户端连接：先握手，再根据 CMD 分发给 TCP/UDP 处理器"""
    try:
        cmd, dst_ip, dst_port = _socks5_parse_request(client_sock)
        # 把 client_sock 交给对应处理器，但 _socks5_parse_request 已经消耗了 greeting+request
        # 所以需要在这里直接根据 cmd 分发
        if cmd == 0x01:
            _handle_socks5_tcp_client(client_sock, client_addr, dst_ip, dst_port)
        elif cmd == 0x03:
            _handle_socks5_udp_client(client_sock, client_addr, dst_ip, dst_port)
        else:
            _socks5_reply(client_sock, '0.0.0.0', 0, success=False, reply_code=0x07)
            client_sock.close()
    except Exception:
        try:
            client_sock.close()
        except Exception:
            pass


def _handle_socks5_tcp_client_after_request(client_sock, client_addr, dst_ip, dst_port):
    server_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server_sock.settimeout(10)
    try:
        server_sock.connect((dst_ip, dst_port))
    except Exception:
        _socks5_reply(client_sock, '0.0.0.0', 0, success=False, reply_code=0x05)
        client_sock.close()
        return

    flow_id = _proxy_next_id('flow')
    flow = Flow(flow_id, client_addr, dst_ip, dst_port, 'TCP')
    flow.client_sock = client_sock
    flow.server_sock = server_sock
    with proxy_state_lock:
        proxy_flows[flow_id] = flow

    local_addr = server_sock.getsockname()
    _socks5_reply(client_sock, local_addr[0], local_addr[1], success=True)

    t1 = threading.Thread(target=_relay_one_direction,
                          args=(client_sock, server_sock, flow, 'C2S', client_addr[0], client_addr[1]),
                          daemon=True)
    t2 = threading.Thread(target=_relay_one_direction,
                          args=(server_sock, client_sock, flow, 'S2C', dst_ip, dst_port),
                          daemon=True)
    t1.start()
    t2.start()
    t1.join()
    t2.join()

    with proxy_state_lock:
        flow.state = 'CLOSED'
        flow.updated_at = time.time()
    try:
        client_sock.close()
    except Exception:
        pass
    try:
        server_sock.close()
    except Exception:
        pass


def _handle_socks5_udp_client_after_request(client_sock, client_addr, dst_ip, dst_port):
    udp_relay = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp_relay.bind(('0.0.0.0', 0))
    relay_addr = udp_relay.getsockname()

    flow_id = _proxy_next_id('flow')
    flow = Flow(flow_id, client_addr, dst_ip, dst_port, 'UDP')
    flow.udp_relay_sock = udp_relay
    flow.udp_client_addr = None
    with proxy_state_lock:
        proxy_flows[flow_id] = flow

    _socks5_reply(client_sock, relay_addr[0], relay_addr[1], success=True)

    udp_relay.settimeout(1.0)
    client_alive = True

    while client_alive:
        try:
            data, addr = udp_relay.recvfrom(65535)
        except socket.timeout:
            try:
                client_sock.settimeout(0)
                if client_sock.recv(1) == b'':
                    client_alive = False
                client_sock.setblocking(True)
            except BlockingIOError:
                client_sock.setblocking(True)
                continue
            except Exception:
                client_alive = False
            continue
        except Exception:
            break

        if flow.udp_client_addr is None or addr == flow.udp_client_addr:
            if len(data) < 10:
                continue
            frag = data[2]
            atyp = data[3]
            if frag != 0x00:
                continue
            if atyp == 0x01:
                target_ip = socket.inet_ntoa(data[4:8])
                target_port = (data[8] << 8) | data[9]
                payload = data[10:]
                direction = 'C2S'
            elif atyp == 0x03:
                dlen = data[4]
                domain = data[5:5+dlen].decode('utf-8', errors='replace')
                target_ip = socket.getaddrinfo(domain, None, socket.AF_INET)[0][4][0]
                target_port = (data[5+dlen] << 8) | data[6+dlen]
                payload = data[7+dlen:]
                direction = 'C2S'
            else:
                continue
        else:
            target_ip = flow.dst_ip
            target_port = flow.dst_port
            payload = data
            direction = 'S2C'

        seg_info = _create_segment(flow, direction, payload,
                                   src_ip=client_addr[0], src_port=client_addr[1])
        if seg_info == 'DROP':
            continue
        if isinstance(seg_info, tuple):
            seg, event = seg_info
            event.wait(timeout=300)
            with proxy_state_lock:
                if seg.state == 'DROPPED':
                    continue
                out_payload = seg.modified_payload if seg.state == 'MODIFIED' else seg.original_payload
        else:
            out_payload = payload

        if direction == 'C2S':
            udp_relay.sendto(out_payload, (target_ip, target_port))
            if flow.udp_client_addr is None:
                flow.udp_client_addr = addr
        else:
            if flow.udp_client_addr:
                header = b'\x00\x00\x00\x01' + socket.inet_aton(target_ip) + bytes([(target_port >> 8) & 0xff, target_port & 0xff])
                udp_relay.sendto(header + out_payload, flow.udp_client_addr)

    with proxy_state_lock:
        flow.state = 'CLOSED'
        flow.updated_at = time.time()
    try:
        udp_relay.close()
    except Exception:
        pass
    try:
        client_sock.close()
    except Exception:
        pass


def _start_proxy(port=1080, bind_host='0.0.0.0'):
    """启动 SOCKS5 代理服务器"""
    with proxy_state_lock:
        if proxy_state['running']:
            raise RuntimeError('代理已在运行')
        try:
            port = int(port)
        except (ValueError, TypeError):
            raise ValueError('端口必须是整数')
        if not (1 <= port <= 65535):
            raise ValueError('端口必须在 1-65535 之间')

    server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server_socket.bind((bind_host, port))
    server_socket.listen(128)

    with proxy_state_lock:
        proxy_state['running'] = True
        proxy_state['server_socket'] = server_socket
        proxy_state['port'] = port
        proxy_state['bind_host'] = bind_host

    listen_thread = threading.Thread(target=_proxy_accept_loop, args=(server_socket,), daemon=True)
    listen_thread.start()
    with proxy_state_lock:
        proxy_state['listen_thread'] = listen_thread


def _stop_proxy():
    """停止 SOCKS5 代理服务器"""
    with proxy_state_lock:
        if not proxy_state['running']:
            return False
        proxy_state['running'] = False
        server_socket = proxy_state.pop('server_socket', None)
        proxy_state['listen_thread'] = None

    if server_socket:
        try:
            server_socket.close()
        except Exception:
            pass

    # 关闭所有 active flow 的 socket，让 relay 线程退出
    with proxy_state_lock:
        for flow in list(proxy_flows.values()):
            if flow.state == 'ACTIVE':
                flow.state = 'CLOSED'
                for ev in list(flow.pending_events.values()):
                    ev.set()
                for sock in [flow.client_sock, flow.server_sock, flow.udp_relay_sock]:
                    if sock:
                        try:
                            sock.close()
                        except Exception:
                            pass
    return True


# ─────────────────────────────────────────────
# API 端点 - MITM SOCKS5 代理
# ─────────────────────────────────────────────

@app.route('/api/proxy/status', methods=['GET'])
def proxy_status():
    """获取代理运行状态"""
    with proxy_state_lock:
        stats = {
            'total_flows': len(proxy_flows),
            'active_flows': sum(1 for f in proxy_flows.values() if f.state == 'ACTIVE'),
            'total_segments': len(proxy_segments),
            'pending_segments': sum(1 for s in proxy_segments.values() if s.state == 'PENDING'),
        }
        return jsonify({
            'running': proxy_state['running'],
            'port': proxy_state['port'],
            'bind_host': proxy_state['bind_host'],
            'stats': stats,
        })


@app.route('/api/proxy/start', methods=['POST'])
def proxy_start():
    """启动 SOCKS5 代理"""
    data = request.get_json(silent=True) or {}
    port = data.get('port', 1080)
    bind_host = data.get('bind_host', '0.0.0.0')
    try:
        _start_proxy(port=port, bind_host=bind_host)
        return jsonify({
            'message': f'SOCKS5 代理已启动: {bind_host}:{port}',
            'running': True,
            'port': int(port),
            'bind_host': bind_host,
        })
    except RuntimeError as e:
        return jsonify({'error': str(e)}), 409
    except ValueError as e:
        return jsonify({'error': str(e)}), 400
    except Exception as e:
        return jsonify({'error': f'启动代理失败: {str(e)}', 'detail': traceback.format_exc()}), 500


@app.route('/api/proxy/stop', methods=['POST'])
def proxy_stop():
    """停止 SOCKS5 代理"""
    try:
        stopped = _stop_proxy()
        if stopped:
            return jsonify({'message': 'SOCKS5 代理已停止', 'running': False})
        return jsonify({'message': '代理未在运行', 'running': False})
    except Exception as e:
        return jsonify({'error': f'停止代理失败: {str(e)}', 'detail': traceback.format_exc()}), 500


@app.route('/api/proxy/rules', methods=['GET'])
def proxy_rules_list():
    """列出拦截规则"""
    with proxy_state_lock:
        return jsonify({'rules': list(proxy_rules)})


@app.route('/api/proxy/rules', methods=['POST'])
def proxy_rules_create():
    """新增拦截规则"""
    data = request.get_json(silent=True) or {}
    name = data.get('name', '').strip()
    target_ip = data.get('target_ip', '').strip() or None
    target_port = data.get('target_port')
    protocol = data.get('protocol', 'ANY')
    action = data.get('action', 'INTERCEPT')
    enabled = data.get('enabled', True)
    intercept_response = data.get('intercept_response', False)

    if not name:
        return jsonify({'error': '规则名称不能为空'}), 400
    if protocol not in ('TCP', 'UDP', 'ANY'):
        return jsonify({'error': 'protocol 必须是 TCP/UDP/ANY'}), 400
    if action not in ('INTERCEPT', 'FORWARD', 'DROP'):
        return jsonify({'error': 'action 必须是 INTERCEPT/FORWARD/DROP'}), 400

    if target_port is not None:
        try:
            target_port = int(target_port)
            if not (1 <= target_port <= 65535):
                raise ValueError
        except (ValueError, TypeError):
            return jsonify({'error': 'target_port 无效'}), 400

    if target_ip:
        try:
            if '/' in target_ip:
                ipaddress.ip_network(target_ip, strict=False)
            else:
                ipaddress.ip_address(target_ip)
        except ValueError:
            return jsonify({'error': 'target_ip 格式无效'}), 400

    rule = {
        'id': _proxy_next_id('rule'),
        'name': name,
        'target_ip': target_ip,
        'target_port': target_port,
        'protocol': protocol,
        'action': action,
        'enabled': bool(enabled),
        'intercept_response': bool(intercept_response),
    }
    with proxy_state_lock:
        proxy_rules.append(rule)
    return jsonify({'id': rule['id'], 'rule': rule})


@app.route('/api/proxy/rules/<int:rule_id>', methods=['PUT'])
def proxy_rules_update(rule_id):
    """更新拦截规则"""
    data = request.get_json(silent=True) or {}
    with proxy_state_lock:
        rule = next((r for r in proxy_rules if r['id'] == rule_id), None)
        if rule is None:
            return jsonify({'error': f'规则 {rule_id} 不存在'}), 404

        if 'name' in data:
            name = data['name'].strip()
            if not name:
                return jsonify({'error': '规则名称不能为空'}), 400
            rule['name'] = name
        if 'target_ip' in data:
            ip = data['target_ip'].strip() or None
            if ip:
                try:
                    if '/' in ip:
                        ipaddress.ip_network(ip, strict=False)
                    else:
                        ipaddress.ip_address(ip)
                except ValueError:
                    return jsonify({'error': 'target_ip 格式无效'}), 400
            rule['target_ip'] = ip
        if 'target_port' in data:
            port = data['target_port']
            if port is None:
                rule['target_port'] = None
            else:
                try:
                    port = int(port)
                    if not (1 <= port <= 65535):
                        raise ValueError
                    rule['target_port'] = port
                except (ValueError, TypeError):
                    return jsonify({'error': 'target_port 无效'}), 400
        if 'protocol' in data:
            if data['protocol'] not in ('TCP', 'UDP', 'ANY'):
                return jsonify({'error': 'protocol 必须是 TCP/UDP/ANY'}), 400
            rule['protocol'] = data['protocol']
        if 'action' in data:
            if data['action'] not in ('INTERCEPT', 'FORWARD', 'DROP'):
                return jsonify({'error': 'action 必须是 INTERCEPT/FORWARD/DROP'}), 400
            rule['action'] = data['action']
        if 'enabled' in data:
            rule['enabled'] = bool(data['enabled'])
        if 'intercept_response' in data:
            rule['intercept_response'] = bool(data['intercept_response'])

        return jsonify({'id': rule['id'], 'rule': rule})


@app.route('/api/proxy/rules/<int:rule_id>', methods=['DELETE'])
def proxy_rules_delete(rule_id):
    """删除拦截规则"""
    with proxy_state_lock:
        rule = next((r for r in proxy_rules if r['id'] == rule_id), None)
        if rule is None:
            return jsonify({'error': f'规则 {rule_id} 不存在'}), 404
        proxy_rules.remove(rule)
    return jsonify({'message': f'规则 {rule_id} 已删除'})


@app.route('/api/proxy/flows', methods=['GET'])
def proxy_flows_list():
    """列出 Flow"""
    active_only = request.args.get('active_only', '0') == '1'
    with proxy_state_lock:
        flows = []
        for f in proxy_flows.values():
            if active_only and f.state != 'ACTIVE':
                continue
            flows.append(f.to_dict(with_counts=True))
        flows.sort(key=lambda x: x['created_at'], reverse=True)
        return jsonify({'flows': flows})


@app.route('/api/proxy/flows/<int:flow_id>', methods=['GET'])
def proxy_flow_detail(flow_id):
    """Flow 详情"""
    with proxy_state_lock:
        flow = proxy_flows.get(flow_id)
        if flow is None:
            return jsonify({'error': f'Flow {flow_id} 不存在'}), 404
        return jsonify(flow.to_dict(with_counts=True))


@app.route('/api/proxy/flows/<int:flow_id>/segments', methods=['GET'])
def proxy_flow_segments(flow_id):
    """某个 Flow 的所有 Segment"""
    with proxy_state_lock:
        flow = proxy_flows.get(flow_id)
        if flow is None:
            return jsonify({'error': f'Flow {flow_id} 不存在'}), 404
        segs = [s.to_dict() for s in proxy_segments.values() if s.flow_id == flow_id]
        segs.sort(key=lambda x: x['created_at'])
        return jsonify({'segments': segs})


@app.route('/api/proxy/segments/<int:segment_id>', methods=['GET'])
def proxy_segment_detail(segment_id):
    """Segment 详情"""
    with proxy_state_lock:
        seg = proxy_segments.get(segment_id)
        if seg is None:
            return jsonify({'error': f'Segment {segment_id} 不存在'}), 404
        return jsonify(seg.to_dict(detail=True))


@app.route('/api/proxy/segments/<int:segment_id>/action', methods=['POST'])
def proxy_segment_action(segment_id):
    """对 Segment 执行 forward / drop / modify"""
    data = request.get_json(silent=True) or {}
    action = data.get('action', '').lower()
    payload_hex = data.get('payload_hex')

    if action not in ('forward', 'drop', 'modify'):
        return jsonify({'error': 'action 必须是 forward/drop/modify'}), 400

    try:
        seg = _forward_or_drop_segment(segment_id, action, payload_hex)
        return jsonify({'message': '操作成功', 'segment': seg.to_dict(detail=True)})
    except ValueError as e:
        return jsonify({'error': str(e)}), 400
    except Exception as e:
        return jsonify({'error': f'处理失败: {str(e)}', 'detail': traceback.format_exc()}), 500


@app.route('/api/proxy/segments/<int:segment_id>/to_packet_store', methods=['POST'])
def proxy_segment_to_packet_store(segment_id):
    """把 Segment 转成 Scapy 包加入 packets_store"""
    with proxy_state_lock:
        seg = proxy_segments.get(segment_id)
        if seg is None:
            return jsonify({'error': f'Segment {segment_id} 不存在'}), 404
        meta = seg.metadata
        payload = seg.modified_payload if seg.modified_payload is not None else seg.original_payload

    try:
        protocol = meta.get('protocol', 'TCP')
        src_ip = meta.get('src_ip', '0.0.0.0')
        dst_ip = meta.get('dst_ip', '0.0.0.0')
        src_port = int(meta.get('src_port', 0)) or 12345
        dst_port = int(meta.get('dst_port', 0)) or 80

        if protocol == 'TCP':
            pkt = IP(src=src_ip, dst=dst_ip) / TCP(sport=src_port, dport=dst_port) / Raw(load=payload)
        elif protocol == 'UDP':
            pkt = IP(src=src_ip, dst=dst_ip) / UDP(sport=src_port, dport=dst_port) / Raw(load=payload)
        else:
            pkt = IP(src=src_ip, dst=dst_ip) / Raw(load=payload)

        pkt = apply_edits_to_packet(pkt, {})
        with proxy_state_lock:
            packet_id = len(packets_store)
            packets_store.append(pkt)
        return jsonify({
            'message': f'已保存为包 #{packet_id + 1}',
            'packet_id': packet_id,
            'summary': packet_to_summary(packet_id, pkt),
        })
    except Exception as e:
        return jsonify({'error': f'转换失败: {str(e)}', 'detail': traceback.format_exc()}), 500


@app.route('/api/proxy/segments/<int:segment_id>/for_free_send', methods=['GET'])
def proxy_segment_for_free_send(segment_id):
    """返回 Segment 信息，用于填充自由发送表单"""
    with proxy_state_lock:
        seg = proxy_segments.get(segment_id)
        if seg is None:
            return jsonify({'error': f'Segment {segment_id} 不存在'}), 404
        meta = seg.metadata
        payload = seg.modified_payload if seg.modified_payload is not None else seg.original_payload
        return jsonify({
            'dst_ip': meta.get('dst_ip', ''),
            'dst_port': meta.get('dst_port', 0),
            'protocol': meta.get('protocol', 'TCP'),
            'payload_hex': payload.hex(),
        })


# ─────────────────────────────────────────────
# 工具函数
# ─────────────────────────────────────────────

def get_protocol(pkt):
    """识别数据包协议，优先级：应用层 > 传输层 > 网络层"""
    # ── 应用层：优先用 scapy 已识别的层 ──
    try:
        if pkt.haslayer('DNS'):
            return 'DNS'
    except Exception:
        pass
    try:
        if pkt.haslayer('HTTP'):
            return 'HTTP'
    except Exception:
        pass

    # ── 传输层判断 ──
    if pkt.haslayer(TCP):
        sport = pkt[TCP].sport
        dport = pkt[TCP].dport
        # 通过端口推断应用层协议
        if 80 in (sport, dport) or 8080 in (sport, dport):
            return 'HTTP'
        if 443 in (sport, dport):
            return 'HTTPS'
        if 21 in (sport, dport):
            return 'FTP'
        if 22 in (sport, dport):
            return 'SSH'
        if 25 in (sport, dport) or 587 in (sport, dport):
            return 'SMTP'
        if 110 in (sport, dport):
            return 'POP3'
        if 143 in (sport, dport):
            return 'IMAP'
        if 3306 in (sport, dport):
            return 'MySQL'
        if 3389 in (sport, dport):
            return 'RDP'
        # 通过 payload 内容推断 HTTP
        if pkt.haslayer(Raw):
            try:
                payload = bytes(pkt[Raw].load)
                if payload.startswith((b'GET ', b'POST ', b'PUT ', b'DELETE ',
                                       b'HEAD ', b'OPTIONS ', b'PATCH ', b'HTTP/')):
                    return 'HTTP'
            except Exception:
                pass
        return 'TCP'

    if pkt.haslayer(UDP):
        sport = pkt[UDP].sport
        dport = pkt[UDP].dport
        if 53 in (sport, dport):
            return 'DNS'
        if 67 in (sport, dport) or 68 in (sport, dport):
            return 'DHCP'
        if 161 in (sport, dport) or 162 in (sport, dport):
            return 'SNMP'
        if 123 in (sport, dport):
            return 'NTP'
        if 69 in (sport, dport):
            return 'TFTP'
        if 5353 in (sport, dport):
            return 'mDNS'
        return 'UDP'

    if pkt.haslayer(ICMP):
        return 'ICMP'

    # ── 网络层判断 ──
    if pkt.haslayer(ARP):
        return 'ARP'

    # 检查 IGMP（通过 IP proto 字段）
    if pkt.haslayer(IP):
        try:
            proto_num = pkt[IP].proto
            if proto_num == 2:
                return 'IGMP'
            if proto_num == 41:
                return 'IPv6-in-IPv4'
            if proto_num == 47:
                return 'GRE'
            if proto_num == 50:
                return 'ESP'
            if proto_num == 51:
                return 'AH'
        except Exception:
            pass
        return 'IP'

    if pkt.haslayer(IPv6):
        return 'IPv6'

    if pkt.haslayer(Ether):
        return 'Ethernet'

    return pkt.__class__.__name__ or 'OTHER'


def packet_to_summary(index, pkt):
    """将数据包转换为摘要字典"""
    summary = {
        'id': index,
        'index': index + 1,
        'proto': '',
        'src_ip': '',
        'dst_ip': '',
        'src_port': '',
        'dst_port': '',
        'length': len(pkt),
    }

    # 填充 IP/IPv6 地址及端口
    if pkt.haslayer(IP):
        summary['src_ip'] = pkt[IP].src
        summary['dst_ip'] = pkt[IP].dst
        if pkt.haslayer(TCP):
            summary['src_port'] = pkt[TCP].sport
            summary['dst_port'] = pkt[TCP].dport
        elif pkt.haslayer(UDP):
            summary['src_port'] = pkt[UDP].sport
            summary['dst_port'] = pkt[UDP].dport
    elif pkt.haslayer(IPv6):
        summary['src_ip'] = pkt[IPv6].src
        summary['dst_ip'] = pkt[IPv6].dst
        if pkt.haslayer(TCP):
            summary['src_port'] = pkt[TCP].sport
            summary['dst_port'] = pkt[TCP].dport
        elif pkt.haslayer(UDP):
            summary['src_port'] = pkt[UDP].sport
            summary['dst_port'] = pkt[UDP].dport
    elif pkt.haslayer(ARP):
        summary['src_ip'] = pkt[ARP].psrc
        summary['dst_ip'] = pkt[ARP].pdst

    # 使用统一协议识别函数
    summary['proto'] = get_protocol(pkt)

    return summary


def _make_serializable(value):
    """将任意值转换为 JSON 可序列化的类型"""
    try:
        if value is None:
            return None
        if isinstance(value, bool):
            return value
        if isinstance(value, int):
            return value
        if isinstance(value, float):
            return value
        if isinstance(value, str):
            return value
        if isinstance(value, bytes):
            return value.hex()
        if isinstance(value, (list, tuple)):
            return [_make_serializable(v) for v in value]
        if isinstance(value, dict):
            return {str(k): _make_serializable(v) for k, v in value.items()}
        # 尝试直接用 int/float 转换（覆盖 EDecimal、FlagValue 等数值类型）
        try:
            int_val = int(value)
            return int_val
        except (TypeError, ValueError):
            pass
        # 兜底：转为字符串
        return str(value)
    except Exception:
        return repr(value)


def layer_to_dict(layer):
    """将单个协议层转换为字典，payload字段使用hex编码"""
    result = {
        'layer_name': layer.__class__.__name__,
        'fields': {}
    }
    for field_name, field_value in layer.fields.items():
        try:
            if isinstance(field_value, bytes):
                result['fields'][field_name] = {
                    'type': 'bytes',
                    'hex': field_value.hex(),
                    'value': repr(field_value)
                }
            elif isinstance(field_value, (list, tuple)):
                result['fields'][field_name] = {
                    'type': 'list',
                    'value': [_make_serializable(v) for v in field_value]
                }
            elif isinstance(field_value, bool):
                result['fields'][field_name] = {
                    'type': 'bool',
                    'value': field_value
                }
            elif isinstance(field_value, int):
                result['fields'][field_name] = {
                    'type': 'int',
                    'value': field_value
                }
            elif isinstance(field_value, float):
                result['fields'][field_name] = {
                    'type': 'float',
                    'value': field_value
                }
            elif isinstance(field_value, str):
                result['fields'][field_name] = {
                    'type': 'str',
                    'value': field_value
                }
            else:
                result['fields'][field_name] = {
                    'type': type(field_value).__name__,
                    'value': _make_serializable(field_value)
                }
        except Exception:
            result['fields'][field_name] = {
                'type': type(field_value).__name__,
                'value': str(field_value)
            }
    return result


def packet_to_layers(pkt):
    """将数据包按协议层分层，返回层列表"""
    layers = []
    current = pkt
    while current is not None and not isinstance(current, type(None)):
        layer_dict = layer_to_dict(current)
        # Raw层payload使用hex
        if isinstance(current, Raw):
            layer_dict['fields']['load'] = {
                'type': 'bytes',
                'hex': current.load.hex() if current.load else '',
                'value': repr(current.load)
            }
        layers.append(layer_dict)
        # 移动到下一层
        if current.payload and current.payload.__class__.__name__ != 'NoPayload':
            current = current.payload
        else:
            break
    return layers


def apply_edits_to_packet(pkt, edits):
    """
    将edits字典中的字段修改应用到数据包。
    edits格式: { "layer_name.field": value, ... }
    例如: { "IP.dst": "1.2.3.4", "TCP.dport": 80, "Raw.load": "deadbeef" }
    """
    for key, value in edits.items():
        parts = key.split('.', 1)
        if len(parts) != 2:
            continue
        layer_name, field_name = parts

        # 找到对应层
        layer = None
        current = pkt
        while current is not None:
            if current.__class__.__name__ == layer_name:
                layer = current
                break
            if current.payload and current.payload.__class__.__name__ != 'NoPayload':
                current = current.payload
            else:
                break

        if layer is None:
            continue

        # 对bytes类型字段做hex解码
        if field_name in ('load',) or isinstance(getattr(layer, field_name, None), bytes):
            if isinstance(value, str):
                try:
                    value = bytes.fromhex(value)
                except ValueError:
                    value = value.encode()
        elif isinstance(value, str):
            # 优先尝试转换为整数（覆盖端口、ttl、flags等整数字段）
            try:
                value = int(value)
            except (ValueError, TypeError):
                # 不是纯整数字符串，保持原始字符串（如 IP 地址）
                pass

        setattr(layer, field_name, value)

    # 删除校验和让scapy重新计算
    _clear_checksums(pkt)
    return pkt


def _is_invalid_mac(mac):
    """判断MAC地址是否无效（全零、广播或空）"""
    if not mac:
        return True
    invalid = {'00:00:00:00:00:00', '0:0:0:0:0:0', 'ff:ff:ff:ff:ff:ff'}
    return mac.lower() in invalid


def _is_local_ip(ip_str):
    """判断IP是否是本机地址（loopback或本机IP）"""
    import socket
    if ip_str.startswith('127.'):
        return True
    try:
        local_ip = socket.gethostbyname(socket.gethostname())
        if ip_str == local_ip:
            return True
    except Exception:
        pass
    # 枚举本机所有IP
    try:
        hostname = socket.gethostname()
        addrs = socket.getaddrinfo(hostname, None)
        local_ips = {a[4][0] for a in addrs}
        if ip_str in local_ips:
            return True
    except Exception:
        pass
    return False


def smart_send(pkt, iface=None):
    """
    智能发送：根据Ethernet层MAC地址情况选择L2或L3发送。
    - 目标IP是本机（loopback/local）：直接用 send() 走L3，让OS通过loopback处理
    - MAC地址有效（非全零、非全FF）：使用 sendp() 走L2
    - MAC地址无效（全零/广播等）：剥离Ethernet层，使用 send() 走L3，由OS处理路由和ARP
    - 无Ethernet层：直接使用 send() 走L3
    """
    kwargs = {'verbose': False}
    if iface:
        kwargs['iface'] = iface

    # 若目标IP是本机地址，直接走L3（OS loopback），无需L2
    if pkt.haslayer(IP):
        dst_ip = pkt[IP].dst
        if _is_local_ip(dst_ip):
            inner = pkt[IP]
            send(inner, **kwargs)
            return

    if pkt.haslayer(Ether):
        eth = pkt[Ether]
        src_invalid = _is_invalid_mac(eth.src)
        dst_invalid = _is_invalid_mac(eth.dst)

        if src_invalid or dst_invalid:
            # MAC无效，尝试自动修正
            fixed = False
            if pkt.haslayer(IP):
                try:
                    # 填充源MAC（来自指定网卡或默认网卡）
                    if src_invalid:
                        src_iface = iface or conf.iface
                        eth.src = get_if_hwaddr(str(src_iface))
                    # 填充目标MAC（ARP解析），过滤无效结果
                    if dst_invalid:
                        dst_mac = getmacbyip(pkt[IP].dst)
                        if dst_mac and not _is_invalid_mac(dst_mac):
                            eth.dst = dst_mac
                            fixed = True
                        else:
                            fixed = False
                    else:
                        fixed = True
                except Exception:
                    fixed = False

            if not fixed:
                # ARP解析失败或非IP包，剥离Ethernet层走L3
                inner = pkt[IP] if pkt.haslayer(IP) else pkt.payload
                send(inner, **kwargs)
                return

        sendp(pkt, **kwargs)
    else:
        send(pkt, **kwargs)


def _clear_checksums(pkt):
    """递归删除校验和字段，让scapy在发送时重新计算"""
    current = pkt
    while current is not None:
        if isinstance(current, IP):
            del current.chksum
        if isinstance(current, TCP):
            del current.chksum
        if isinstance(current, UDP):
            del current.chksum
        if isinstance(current, ICMP):
            del current.chksum
        if current.payload and current.payload.__class__.__name__ != 'NoPayload':
            current = current.payload
        else:
            break


# ─────────────────────────────────────────────
# 路由 - 静态文件
# ─────────────────────────────────────────────

@app.route('/')
def index():
    return send_from_directory('static', 'index.html')


# ─────────────────────────────────────────────
# API 端点
# ─────────────────────────────────────────────

@app.route('/api/upload', methods=['POST'])
def upload_pcap():
    """上传pcap文件，解析后返回数据包摘要列表"""
    global packets_store

    if 'file' not in request.files:
        return jsonify({'error': '未找到文件字段，请使用 file 作为表单字段名'}), 400

    file = request.files['file']
    if file.filename == '':
        return jsonify({'error': '未选择文件'}), 400

    if not file.filename.lower().endswith(('.pcap', '.pcapng', '.cap')):
        return jsonify({'error': '仅支持 .pcap / .pcapng / .cap 格式文件'}), 400

    # 写入临时文件
    suffix = os.path.splitext(file.filename)[1]
    with tempfile.NamedTemporaryFile(delete=False, suffix=suffix) as tmp:
        tmp_path = tmp.name
        file.save(tmp_path)

    try:
        pkts = rdpcap(tmp_path)
        packets_store = list(pkts)
        summaries = [packet_to_summary(i, p) for i, p in enumerate(packets_store)]
        return jsonify({
            'message': f'成功加载 {len(packets_store)} 个数据包',
            'count': len(packets_store),
            'packets': summaries
        })
    except Exception as e:
        return jsonify({'error': f'解析pcap失败: {str(e)}'}), 500
    finally:
        try:
            os.unlink(tmp_path)
        except Exception:
            pass


@app.route('/api/packets', methods=['GET'])
def get_packets():
    """获取当前已加载的数据包摘要列表"""
    summaries = [packet_to_summary(i, p) for i, p in enumerate(packets_store)]
    return jsonify({
        'count': len(summaries),
        'packets': summaries
    })


@app.route('/api/packets/<int:packet_id>', methods=['GET'])
def get_packet_detail(packet_id):
    """获取单个数据包详细内容，按协议层分层展示所有字段"""
    if packet_id < 0 or packet_id >= len(packets_store):
        return jsonify({'error': f'数据包 id={packet_id} 不存在'}), 404

    pkt = packets_store[packet_id]
    summary = packet_to_summary(packet_id, pkt)

    # 构建前端所需格式的 layers：[{name, fields:[{name,value}]}]
    layers_out = []
    current = pkt
    while current is not None:
        if current.__class__.__name__ == 'NoPayload':
            break
        layer_name = current.__class__.__name__
        fields_out = []
        for fname in current.fields_desc:
            fname = fname.name
            try:
                fval = current.fields.get(fname, getattr(current, fname, None))
                fields_out.append({'name': fname, 'value': str(_make_serializable(fval))})
            except Exception:
                pass
        layers_out.append({'name': layer_name, 'fields': fields_out})
        if current.payload and current.payload.__class__.__name__ != 'NoPayload':
            current = current.payload
        else:
            break

    # 原始字节(hex) — 前端 buildDetail 期望字段名为 raw_bytes
    raw_bytes = bytes(pkt).hex()

    return jsonify({
        'id': packet_id,
        'index': packet_id + 1,
        'proto': summary['proto'],
        'src_ip': summary['src_ip'],
        'dst_ip': summary['dst_ip'],
        'layers': layers_out,
        'raw_bytes': raw_bytes
    })


@app.route('/api/packets/<int:packet_id>', methods=['PUT'])
def edit_packet(packet_id):
    """编辑单个数据包字段"""
    if packet_id < 0 or packet_id >= len(packets_store):
        return jsonify({'error': f'数据包 id={packet_id} 不存在'}), 404

    data = request.get_json()
    if not data or ('edits' not in data and 'fields' not in data):
        return jsonify({'error': '请求体必须包含 edits 或 fields 字段'}), 400

    try:
        pkt = packets_store[packet_id]
        edits = data.get('edits') or data.get('fields') or {}
        pkt = apply_edits_to_packet(pkt, edits)
        packets_store[packet_id] = pkt
        return jsonify({
            'message': '数据包修改成功',
            'id': packet_id,
            'summary': packet_to_summary(packet_id, pkt)
        })
    except Exception as e:
        return jsonify({'error': f'编辑数据包失败: {str(e)}', 'detail': traceback.format_exc()}), 500


@app.route('/api/packets/batch', methods=['PUT'])
def batch_edit_packets():
    """批量编辑多个数据包"""
    data = request.get_json()
    if not data or 'ids' not in data or ('edits' not in data and 'fields' not in data):
        return jsonify({'error': '请求体必须包含 ids 和 edits/fields 字段'}), 400

    ids = data['ids']
    edits = data.get('edits') or data.get('fields') or {}

    if not isinstance(ids, list):
        return jsonify({'error': 'ids 必须是列表'}), 400

    results = []
    errors = []

    for pid in ids:
        if pid < 0 or pid >= len(packets_store):
            errors.append({'id': pid, 'error': f'数据包 id={pid} 不存在'})
            continue
        try:
            pkt = packets_store[pid]
            pkt = apply_edits_to_packet(pkt, edits)
            packets_store[pid] = pkt
            results.append({'id': pid, 'summary': packet_to_summary(pid, pkt)})
        except Exception as e:
            errors.append({'id': pid, 'error': str(e)})

    return jsonify({
        'message': f'批量编辑完成: 成功 {len(results)} 个, 失败 {len(errors)} 个',
        'success': results,
        'errors': errors
    })


@app.route('/api/interfaces', methods=['GET'])
def get_interfaces():
    """获取系统可用网卡列表"""
    try:
        ifaces = []
        # scapy conf.ifaces 提供详细网卡信息
        if hasattr(conf, 'ifaces') and conf.ifaces:
            for iface_name, iface_obj in conf.ifaces.items():
                entry = {
                    'name': iface_name,
                    'description': '',
                    'ip': '',
                    'mac': ''
                }
                if hasattr(iface_obj, 'description'):
                    entry['description'] = iface_obj.description or iface_name
                elif hasattr(iface_obj, 'name'):
                    entry['description'] = iface_obj.name
                if hasattr(iface_obj, 'ip'):
                    entry['ip'] = str(iface_obj.ip) if iface_obj.ip else ''
                if hasattr(iface_obj, 'mac'):
                    entry['mac'] = str(iface_obj.mac) if iface_obj.mac else ''
                ifaces.append(entry)
        else:
            # 降级：使用get_if_list()
            for name in get_if_list():
                ifaces.append({
                    'name': name,
                    'description': name,
                    'ip': '',
                    'mac': ''
                })

        return jsonify({'interfaces': ifaces, 'count': len(ifaces)})
    except Exception as e:
        return jsonify({'error': f'获取网卡列表失败: {str(e)}', 'detail': traceback.format_exc()}), 500


@app.route('/api/send', methods=['POST'])
def send_packets():
    """发送数据包（原始发送模式）"""
    data = request.get_json()
    if not data:
        return jsonify({'error': '请求体不能为空'}), 400

    ids = data.get('ids', [])
    iface = data.get('iface') or data.get('interface') or None
    count = data.get('count', 1)   # 每个包发送次数
    interval = data.get('interval', 0)  # 发送间隔(秒)

    if not ids:
        return jsonify({'error': '请提供要发送的数据包 ids 列表'}), 400

    pkts_to_send = []
    for pid in ids:
        if pid < 0 or pid >= len(packets_store):
            return jsonify({'error': f'数据包 id={pid} 不存在'}), 404
        pkts_to_send.append(packets_store[pid])

    try:
        kwargs = {'verbose': False}
        if iface:
            kwargs['iface'] = iface
        if interval > 0:
            kwargs['inter'] = interval

        # 每个包发送 count 次（使用智能发送，自动处理MAC地址）
        total_sent = 0
        for pkt in pkts_to_send:
            for _ in range(count):
                smart_send(pkt, iface=iface)
                total_sent += 1

        return jsonify({
            'message': f'成功发送 {total_sent} 个数据包',
            'sent_count': total_sent
        })
    except PermissionError:
        return jsonify({'error': '权限不足，请以管理员身份运行程序'}), 403
    except Exception as e:
        return jsonify({'error': f'发送失败: {str(e)}', 'detail': traceback.format_exc()}), 500


@app.route('/api/send/tcp', methods=['POST'])
def send_tcp():
    """
    TCP连接模式发送。支持两种模式:
    - socket模式（默认）: 使用真实socket建立TCP连接，操作系统处理TCP栈，可靠稳定（与tcpliveplay.py一致）
    - scapy模式: 手动三次握手（高级选项，Linux上正常工作；Windows上内核可能自动发送RST）

    支持两种调用方式:
    方式1 (与/api/send一致): {
        "ids": [0],            // 从packets_store中取包，自动提取IP/TCP信息
        "iface": "网卡名",     // 可选，也支持 "interface"
        "timeout": 5,
        "mode": "socket"       // 可选，"socket"（默认）或 "scapy"
    }
    方式2 (直接传参): {
        "src_ip": "...",
        "dst_ip": "...",
        "src_port": 12345,
        "dst_port": 80,
        "payload": "hex字符串",
        "payload_encoding": "hex" | "utf8",
        "iface": "网卡名(可选)",
        "timeout": 5,
        "mode": "socket"       // 可选，"socket"（默认）或 "scapy"
    }
    """
    try:
        data = request.get_json()
        if not data:
            return jsonify({'error': '请求体不能为空'}), 400

        iface = data.get('iface') or data.get('interface') or None
        timeout = data.get('timeout', 5)
        mode = data.get('mode', 'socket')  # 默认使用socket模式（与tcpliveplay.py一致，可靠稳定）

        # ── 方式1：通过 ids 从 packets_store 提取信息 ──
        ids = data.get('ids')
        if ids is not None:
            if not isinstance(ids, list) or len(ids) == 0:
                return jsonify({'error': 'ids 必须是非空列表'}), 400

            # 批量模式下缩短超时，避免多包累计等待过长
            batch_timeout = min(timeout, 3) if len(ids) > 1 else timeout

            results = []
            for pkt_id in ids:
                try:
                    if pkt_id < 0 or pkt_id >= len(packets_store):
                        results.append({'id': pkt_id, 'error': f'数据包 id={pkt_id} 不存在'})
                        continue

                    pkt = packets_store[pkt_id]

                    # 提取 IP/TCP 信息
                    if not pkt.haslayer(IP):
                        results.append({'id': pkt_id, 'error': f'数据包 id={pkt_id} 没有IP层，无法进行TCP发送'})
                        continue
                    if not pkt.haslayer(TCP):
                        results.append({'id': pkt_id, 'error': f'数据包 id={pkt_id} 没有TCP层，无法进行TCP连接模式发送'})
                        continue

                    src_ip   = pkt[IP].src
                    dst_ip   = pkt[IP].dst
                    src_port = pkt[TCP].sport
                    dst_port = pkt[TCP].dport
                    payload_bytes = bytes(pkt[Raw].load) if pkt.haslayer(Raw) else b''

                    warnings = []

                    # 1. 无payload提示
                    if not payload_bytes:
                        warnings.append("此包为TCP控制包（如SYN/ACK/FIN），无应用层数据可发送。如需发送数据，请选择包含HTTP请求等应用层数据的包。")

                    # 2. 方向检测/端口合理性检查
                    COMMON_SERVICE_PORTS = [80, 443, 8080, 8443, 8888, 3000, 5000, 5001, 8000, 9000, 3306, 5432, 6379, 27017, 22, 21, 25, 110, 143, 993, 995, 587]
                    if dst_port > 10000 and (src_port <= 10000 or src_port in COMMON_SERVICE_PORTS):
                        warnings.append(f"此包的目标端口 {dst_port} 疑似为客户端临时端口，该包可能是服务端响应包。如果连接失败，请尝试选择反方向的请求包。")

                    # 检查目标IP是否明显不可路由
                    skip_reason = _check_dst_ip_routable(dst_ip)
                    if skip_reason:
                        results.append({'id': pkt_id, 'error': skip_reason})
                        continue

                    if mode == 'scapy':
                        # TCP握手必须使用本机真实IP，否则SYN-ACK无法路由回来
                        src_ip, auto_replaced = _get_local_ip_for_scapy(src_ip, dst_ip, iface)
                        r = _do_tcp_scapy_send(src_ip, dst_ip, src_port, dst_port,
                                               payload_bytes, iface, batch_timeout)
                        if auto_replaced:
                            r['info'] = f'源IP已自动替换为本机地址 {src_ip}（TCP握手要求）'
                    else:
                        r = _do_tcp_socket_send(src_ip, dst_ip, src_port, dst_port,
                                                payload_bytes, batch_timeout)

                    if warnings:
                        r['warnings'] = warnings

                    if 'error' in r:
                        results.append({'id': pkt_id, 'error': r['error'], **{k: v for k, v in r.items() if k != 'error'}})
                    else:
                        results.append({'id': pkt_id, **r})

                except Exception as e:
                    results.append({'id': pkt_id, 'error': f'发送异常: {str(e)}'})

            success_count = sum(1 for r in results if 'error' not in r)
            failed_count  = sum(1 for r in results if 'error' in r)

            return jsonify({
                'results': results,
                'summary': {
                    'total': len(ids),
                    'success': success_count,
                    'failed': failed_count
                }
            })

        # ── 方式2：直接传 src_ip / dst_ip / src_port / dst_port ──
        src_ip = data.get('src_ip')
        dst_ip = data.get('dst_ip')
        src_port = data.get('src_port')
        dst_port = data.get('dst_port')
        payload_str = data.get('payload', '')
        payload_encoding = data.get('payload_encoding', 'hex')

        if not all([src_ip, dst_ip, src_port, dst_port]):
            return jsonify({'error': '缺少必要参数: 请提供 ids 或 (src_ip, dst_ip, src_port, dst_port)'}), 400

        # 解析payload
        try:
            if payload_encoding == 'hex':
                payload_bytes = bytes.fromhex(payload_str) if payload_str else b''
            else:
                payload_bytes = payload_str.encode('utf-8') if payload_str else b''
        except Exception as e:
            return jsonify({'error': f'payload解析失败: {str(e)}'}), 400

        if mode == 'scapy':
            auto_src = data.get('auto_src', True)
            if auto_src:
                # TCP握手必须使用本机真实IP，否则SYN-ACK无法路由回来
                src_ip, auto_replaced = _get_local_ip_for_scapy(src_ip, dst_ip, iface)
            else:
                auto_replaced = False
            r = _do_tcp_scapy_send(src_ip, dst_ip, src_port, dst_port,
                                   payload_bytes, iface, timeout)
            if auto_replaced:
                r['info'] = f'源IP已自动替换为本机地址 {src_ip}（TCP握手要求）'
        else:
            r = _do_tcp_socket_send(src_ip, dst_ip, src_port, dst_port,
                                    payload_bytes, timeout)
        if 'error' in r:
            code = 403 if 'permission' in r.get('error', '').lower() else 502
            return jsonify(r), code
        return jsonify(r)

    except Exception as e:
        return jsonify({'error': f'TCP发送服务异常: {str(e)}', 'detail': traceback.format_exc()}), 500


def _check_dst_ip_routable(dst_ip):
    """
    检查目标IP是否明显不可路由，返回错误原因字符串或 None。
    不可路由的IP：0.0.0.0、未指定地址(255.255.255.255)、224.x.x.x广播组播等。
    """
    if not dst_ip:
        return '目标IP为空'
    # 未指定地址
    if dst_ip == '0.0.0.0':
        return f'目标IP {dst_ip!r} 为未指定地址，跳过发送'
    # 广播地址
    if dst_ip == '255.255.255.255':
        return f'目标IP {dst_ip!r} 为广播地址，不支持TCP连接'
    # 组播地址
    try:
        first_octet = int(dst_ip.split('.')[0])
        if 224 <= first_octet <= 239:
            return f'目标IP {dst_ip!r} 为组播地址，不支持TCP连接'
    except (ValueError, IndexError):
        return f'目标IP {dst_ip!r} 格式非法'
    return None


def _is_local_ip(ip):
    """检测一个IP是否为本机地址"""
    import socket
    try:
        # 获取本机所有IP
        hostname = socket.gethostname()
        local_ips = set()
        local_ips.add('127.0.0.1')
        local_ips.add('::1')
        try:
            for info in socket.getaddrinfo(hostname, None):
                local_ips.add(info[4][0])
        except Exception:
            pass
        # 也通过scapy获取
        try:
            from scapy.arch import get_if_addr
            from scapy.config import conf as scapy_conf
            for iface_obj in scapy_conf.ifaces.values():
                try:
                    iip = get_if_addr(iface_obj.name)
                    if iip:
                        local_ips.add(iip)
                except Exception:
                    pass
        except Exception:
            pass
        return ip in local_ips
    except Exception:
        return ip == '127.0.0.1'


def _get_local_ip_for_scapy(src_ip, dst_ip, iface):
    """获取本机真实IP用于scapy TCP发包，返回 (ip, auto_replaced) 元组"""
    try:
        from scapy.arch import get_if_addr
        from scapy.config import conf as scapy_conf
        import scapy.interfaces as ifaces_mod

        if iface:
            local_ip = get_if_addr(iface)
        else:
            # 通过路由表获取到达 dst_ip 的出口IP
            local_ip = scapy_conf.route.route(dst_ip)[1]

        # 如果路由返回127.0.0.1（目标是本机），尝试获取真实网卡IP
        if local_ip == '127.0.0.1' or local_ip == '0.0.0.0' or not local_ip:
            # 尝试常见网卡名
            for if_name in ['eth0', 'ens33', 'wlan0', 'en0']:
                try:
                    ip = get_if_addr(if_name)
                    if ip and ip != '0.0.0.0' and ip != '127.0.0.1':
                        local_ip = ip
                        break
                except Exception:
                    continue
            # 如果还是没找到，遍历所有网卡
            if local_ip == '127.0.0.1' or local_ip == '0.0.0.0' or not local_ip:
                try:
                    for iface_obj in scapy_conf.ifaces.values():
                        ip = get_if_addr(iface_obj.name)
                        if ip and ip != '0.0.0.0' and ip != '127.0.0.1':
                            local_ip = ip
                            break
                except Exception:
                    pass

        if local_ip and local_ip != '0.0.0.0' and local_ip != '127.0.0.1':
            if local_ip != src_ip:
                return local_ip, True
    except Exception:
        pass  # 获取失败则保持原值
    return src_ip, False


def _do_tcp_socket_send(src_ip, dst_ip, src_port, dst_port, payload_bytes, timeout):
    """使用真实socket建立TCP连接并发送payload（socket模式，默认）"""
    import socket
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        # 绑定源地址和端口（如果源端口可用的话）
        # src_ip 为空字符串时跳过 bind，让 OS 自动分配源地址
        if src_ip:
            try:
                sock.bind((src_ip, src_port))
            except OSError:
                # 源端口被占用，让OS分配
                try:
                    sock.bind((src_ip, 0))
                except OSError:
                    # 源IP也绑不了（不是本机IP），就不绑定
                    pass

        # 连接目标
        sock.connect((dst_ip, dst_port))

        # 发送payload
        sent = 0
        if payload_bytes:
            sent = sock.send(payload_bytes)

        # 尝试接收响应
        response_data = b''
        try:
            response_data = sock.recv(4096)
        except socket.timeout:
            pass

        sock.close()

        return {
            'message': 'TCP连接发送成功 (socket模式)',
            'handshake': {'connected': True},
            'payload_sent_bytes': sent,
            'response': {
                'data_hex': response_data.hex() if response_data else '',
                'data_text': response_data.decode('utf-8', errors='replace')[:500] if response_data else '',
                'length': len(response_data)
            }
        }
    except socket.timeout:
        return {'error': f'连接超时: {dst_ip}:{dst_port} 未响应'}
    except ConnectionRefusedError:
        return {'error': f'连接被拒绝: {dst_ip}:{dst_port}'}
    except OSError as e:
        return {'error': f'网络错误: {str(e)}'}
    except Exception as e:
        return {'error': f'发送失败: {str(e)}'}


def _do_tcp_scapy_send(src_ip, dst_ip, src_port, dst_port,
                       payload_bytes, iface, timeout):
    """执行TCP三次握手 + 发送payload + FIN，返回结果字典（scapy原始模式，Windows上可能因内核RST导致握手失败）"""
    try:
        send_kwargs = {'verbose': False}
        sr1_kwargs = {'timeout': timeout, 'verbose': False}
        if iface:
            send_kwargs['iface'] = iface
            sr1_kwargs['iface'] = iface

        import random
        seq_init = random.randint(1000, 0x7FFFFFFF)

        # Step 1: 发送 SYN
        syn_pkt = IP(src=src_ip, dst=dst_ip) / TCP(
            sport=src_port, dport=dst_port,
            flags='S', seq=seq_init
        )
        syn_ack = sr1(syn_pkt, **sr1_kwargs)

        if syn_ack is None:
            return {'error': 'SYN-ACK 超时，目标主机未响应'}

        if not syn_ack.haslayer(TCP):
            return {'error': '收到的响应不包含TCP层'}

        if syn_ack[TCP].flags != 0x12:  # SYN+ACK = 0x12
            return {
                'error': f'未收到 SYN-ACK，收到的flags={hex(int(syn_ack[TCP].flags))}',
                'flags': int(syn_ack[TCP].flags)
            }

        server_seq = syn_ack[TCP].seq
        server_ack = syn_ack[TCP].ack

        # Step 2: 发送 ACK 完成握手
        ack_pkt = IP(src=src_ip, dst=dst_ip) / TCP(
            sport=src_port, dport=dst_port,
            flags='A',
            seq=seq_init + 1,
            ack=server_seq + 1
        )
        send(ack_pkt, **send_kwargs)

        # Step 3: 发送数据
        response = None
        if payload_bytes:
            data_pkt = IP(src=src_ip, dst=dst_ip) / TCP(
                sport=src_port, dport=dst_port,
                flags='PA',
                seq=seq_init + 1,
                ack=server_seq + 1
            ) / Raw(load=payload_bytes)
            response = sr1(data_pkt, **sr1_kwargs)

        # Step 4: 发送 FIN
        fin_seq = seq_init + 1 + (len(payload_bytes) if payload_bytes else 0)
        fin_pkt = IP(src=src_ip, dst=dst_ip) / TCP(
            sport=src_port, dport=dst_port,
            flags='FA',
            seq=fin_seq,
            ack=server_seq + 1
        )
        send(fin_pkt, **send_kwargs)

        import platform
        result = {
            'message': 'TCP连接模式发送成功',
            'handshake': {
                'syn_sent': True,
                'syn_ack_received': True,
                'ack_sent': True
            },
            'payload_sent_bytes': len(payload_bytes),
        }

        if platform.system() == 'Windows':
            result['warning'] = 'Windows系统内核可能自动发送RST导致握手失败，如遇问题建议在Linux上使用或添加防火墙规则阻止RST'

        if response is not None:
            result['response'] = {
                'src_ip': response[IP].src if response.haslayer(IP) else '',
                'flags': int(response[TCP].flags) if response.haslayer(TCP) else 0,
                'raw_hex': bytes(response).hex()
            }

        return result

    except PermissionError:
        return {'error': '权限不足，请以管理员身份运行程序'}
    except Exception as e:
        return {'error': f'TCP发送失败: {str(e)}', 'detail': traceback.format_exc()}


@app.route('/api/send/custom', methods=['POST'])
def send_custom_packet():
    """自由发送：用户直接输入目标地址、端口、载荷，选择协议发送——无需依赖 pcap 中已有的包"""
    import socket as _socket
    try:
        data = request.json
        if not data:
            return jsonify({'error': '请求体不能为空'}), 400

        dst_ip       = data.get('dst_ip', '').strip()
        dst_port_raw = data.get('dst_port', 0)
        protocol     = data.get('protocol', 'TCP').upper()
        payload_text = data.get('payload', '')
        payload_hex  = data.get('payload_hex', '').strip()

        # 参数校验
        if not dst_ip:
            return jsonify({'error': '目标地址不能为空'}), 400
        try:
            dst_port = int(dst_port_raw)
        except (ValueError, TypeError):
            return jsonify({'error': '端口必须为整数'}), 400
        if dst_port < 1 or dst_port > 65535:
            return jsonify({'error': '端口无效（1-65535）'}), 400

        # payload 处理：优先用 hex，否则用文本（支持 \r\n 等转义）
        if payload_hex:
            try:
                payload_bytes = bytes.fromhex(payload_hex)
            except ValueError as e:
                return jsonify({'error': f'payload_hex 格式无效: {str(e)}'}), 400
        else:
            # 处理转义字符
            payload_text = (payload_text
                .replace('\\r\\n', '\r\n')
                .replace('\\r', '\r')
                .replace('\\n', '\n')
                .replace('\\t', '\t'))
            payload_bytes = payload_text.encode('utf-8')

        if protocol == 'TCP':
            # src_ip 传空字符串，让 OS 自动分配源地址
            result = _do_tcp_socket_send('', dst_ip, 0, dst_port, payload_bytes, 5)

        elif protocol == 'UDP':
            try:
                sock = _socket.socket(_socket.AF_INET, _socket.SOCK_DGRAM)
                sock.settimeout(3)
                sock.sendto(payload_bytes, (dst_ip, dst_port))
                # 尝试接收响应
                response_data = b''
                try:
                    response_data, _ = sock.recvfrom(4096)
                except _socket.timeout:
                    pass
                sock.close()
                result = {
                    'message': 'UDP发送成功',
                    'payload_sent_bytes': len(payload_bytes),
                    'response': {
                        'data_hex':  response_data.hex() if response_data else '',
                        'data_text': response_data.decode('utf-8', errors='replace')[:500] if response_data else '',
                        'length':    len(response_data)
                    }
                }
            except Exception as e:
                result = {'error': f'UDP发送失败: {str(e)}'}
        else:
            return jsonify({'error': f'不支持的协议: {protocol}'}), 400

        if 'error' in result:
            return jsonify(result), 502
        return jsonify(result)

    except Exception as e:
        return jsonify({'error': f'自由发送异常: {str(e)}', 'detail': traceback.format_exc()}), 500


# ─────────────────────────────────────────────
# 启动入口
# ─────────────────────────────────────────────

if __name__ == '__main__':
    print("=" * 60)
    print("  Scapy Packet Sender - Flask 后端")
    print("=" * 60)
    print()
    print("  [!] 注意: 发送数据包需要管理员 / root 权限!")
    print("  请在 Windows 上以【管理员身份】运行此程序。")
    print()
    print("  服务地址: http://0.0.0.0:5000")
    print("  访问地址: http://127.0.0.1:5000")
    print()
    print("  [!] MITM SOCKS5 代理功能仅可在授权测试环境中使用!")
    print()
    print("  API 端点列表:")
    print("    POST   /api/upload          上传pcap文件")
    print("    GET    /api/packets         获取数据包摘要列表")
    print("    GET    /api/packets/<id>    获取数据包详情")
    print("    PUT    /api/packets/<id>    编辑单个数据包")
    print("    PUT    /api/packets/batch   批量编辑数据包")
    print("    GET    /api/interfaces      获取网卡列表")
    print("    POST   /api/send            发送数据包")
    print("    POST   /api/send/tcp        TCP连接模式发送")
    print("    POST   /api/send/custom     自由发送（直接输入目标+载荷）")
    print("    GET    /api/proxy/status    代理状态")
    print("    POST   /api/proxy/start     启动SOCKS5代理")
    print("    POST   /api/proxy/stop      停止SOCKS5代理")
    print("    GET    /api/proxy/rules     拦截规则列表")
    print("    GET    /api/proxy/flows     活动连接列表")
    print("    GET    /api/proxy/segments/<id>  数据段详情")
    print("=" * 60)

    # 确保 static 目录存在
    static_dir = os.path.join(os.path.dirname(__file__), 'static')
    os.makedirs(static_dir, exist_ok=True)

    app.run(host='0.0.0.0', port=5000, debug=False)
