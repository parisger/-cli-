# mdnsmap

一个用于“网站测绘/资产发现”的 mDNS CLI 工具。

## 功能

- 输入 **IP 网段(CIDR)** 和 **端口范围**，在局域网内通过 **mDNS/DNS-SD** 发现服务并输出资产信息：
  - IP（IPv4/IPv6）
  - Port
  - Hostname
  - 深度识别 Banner（TXT 记录 `key=value` 等）
- 支持“数据集回放”模式：把采集到的结果落盘，再对落盘数据进行解析验证 banner 深度。

## 使用

### 扫描（在线 mDNS 发现）

```bash
mdnsmap.exe scan -cidr 192.168.1.0/24 -ports 1-65535 -timeout 8s
```

### 保存数据集（JSONL）

```bash
mdnsmap.exe scan -cidr 192.168.1.0/24 -ports 1-65535 -timeout 8s -dataset out.jsonl
```

### 回放验证（离线）

```bash
mdnsmap.exe replay -dataset out.jsonl -cidr 192.168.1.0/24 -ports 1-65535
```

## 说明

- mDNS 通过组播发现，适用于同一二层/同一网段可达的局域网环境。
- 端口范围过滤针对的是 **DNS-SD SRV 记录中的服务端口**（例如 `_http._tcp.local` 的 80/5000/445 等），不是 5353。

