# Scapy Packet Sender

基于 Scapy 的 Web 端网络数据包发送工具，提供 PCAP 导入、数据包编辑、多模式发送和自由发送等功能。

## 功能特性

### 📦 PCAP 数据包管理
- 导入 PCAP/PCAPNG 文件，自动解析并展示数据包列表
- 支持按协议（TCP/UDP/HTTP等）分类显示
- 数据包详情查看：逐层展示 Ethernet/IP/TCP/UDP/Raw 各层字段
- 字段编辑：双击可直接修改 IP、端口、TTL、载荷等关键字段
- 批量编辑：一次性修改多个数据包的共同字段

### 📡 自由发送（类 Burp Suite Repeater）
- 独立的 Tab 页面，支持直接输入目标地址、端口、载荷内容
- TCP/UDP 协议选择
- 实时 HEX 预览
- 响应内容展示（文本 + HEX）
- 发送历史记录，可点击回填重发
- 从数据包列表右键「发送到自由发送」，自动填充参数

### 🚀 多模式发送
- **TCP 连接模式（Socket）**：建立真实 TCP 连接发送应用层数据，兼容性最佳
- **TCP Scapy 模式**：使用 Scapy 手动构造 TCP 三次握手（高级用途）
- **智能发送**：自动识别协议，根据包类型选择最优发送方式
- **批量发送**：一键发送多个选中的数据包，独立错误处理

### 🔧 智能辅助
- 自动检测无载荷的 TCP 控制包（SYN/ACK/FIN），给出明确提示
- 服务端响应包方向检测，避免连接到客户端临时端口
- 源 IP 自动替换为本机真实地址（TCP 握手需要）
- Raw 层载荷文本/HEX 双模式编辑器

## 截图

### 数据包列表
![数据包列表](screenshots/01_packet_list_full.png)

### 自由发送
![自由发送](screenshots/02_free_send_page.png)

## 技术栈

- **后端**：Python + Flask + Scapy
- **前端**：Vue.js 3（CDN）+ 原生 CSS
- **通信**：RESTful API
- **跨平台**：支持 Windows / Linux / macOS

## 快速部署

### 环境要求
- Python 3.8+
- pip

### 安装步骤

```bash
# 克隆项目
git clone https://github.com/abcde55555/scapy_packetSender.git
cd scapy_packetSender

# 安装依赖
pip install -r requirements.txt

# 启动服务
python app.py
```

服务启动后访问 http://localhost:5000

### Linux 下需要 root 权限（Scapy 需要原始套接字）

```bash
sudo python app.py
```

### 注意事项
- Scapy TCP 模式在 Linux 下需配置 iptables 阻止内核 RST：
  ```bash
  sudo iptables -A OUTPUT -p tcp --tcp-flags RST RST -j DROP
  ```
- Windows 下推荐使用 Socket 模式（默认），无需额外配置

## 项目结构

```
scapy_packetSender/
├── app.py              # Flask 后端（API + 发送逻辑）
├── static/
│   └── index.html      # 前端单页应用
├── requirements.txt    # Python 依赖
├── screenshots/        # 项目截图
└── .gitignore
```

## 优势对比

| 特性 | 本工具 | Wireshark | Packet Sender |
|------|--------|-----------|---------------|
| Web 界面 | ✅ | ❌ | ❌ |
| PCAP 导入+编辑+重放 | ✅ | 仅查看 | ❌ |
| 自由发送（Repeater） | ✅ | ❌ | ✅ |
| 右键发送到 Repeater | ✅ | ❌ | ❌ |
| 跨平台部署 | ✅ | ✅ | ✅ |
| 无需安装客户端 | ✅（浏览器即用）| ❌ | ❌ |
| 支持 Scapy 原始发包 | ✅ | ❌ | ❌ |
| 批量发送 | ✅ | ❌ | 部分 |
| 载荷文本/HEX编辑 | ✅ | ❌ | ✅ |

## API 接口

| 接口 | 方法 | 功能 |
|------|------|------|
| `/api/upload` | POST | 上传 PCAP 文件 |
| `/api/packets` | GET | 获取数据包列表 |
| `/api/packets/<id>` | GET/PUT | 查看/编辑单个包 |
| `/api/packets/batch` | PUT | 批量编辑 |
| `/api/send/tcp` | POST | TCP 模式发送 |
| `/api/send/smart` | POST | 智能发送 |
| `/api/send/custom` | POST | 自由发送 |
| `/api/interfaces` | GET | 获取网卡列表 |

## License

MIT
