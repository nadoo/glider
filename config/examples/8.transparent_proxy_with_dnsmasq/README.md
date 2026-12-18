
## 8. Transparent Proxy with dnsmasq

### Setup a redirect proxy and a dns server with glider

`glider.conf`:
```bash
verbose=True
listen=redir://:1081
forward=http://forwarder1:8080,socks5://forwarder2:1080
forward=http://1.1.1.1:8080
dns=:5353
dnsserver=8.8.8.8:53
strategy=rr
checkinterval=30
```

Choose one of the following netfilter backends on your Linux gateway:

---

### Option A: iptables + ipset

#### 1. Create an ipset manually
```bash
ipset create myset hash:net
```

#### 2. Configure dnsmasq
```bash
server=/example1.com/127.0.0.1#5353
ipset=/example1.com/myset
server=/example2.com/127.0.0.1#5353
ipset=/example2.com/myset
server=/example3.com/127.0.0.1#5353
ipset=/example4.com/myset
```

#### 3. Configure iptables on your Linux gateway
```bash
iptables -t nat -I PREROUTING -p tcp -m set --match-set myset dst -j REDIRECT --to-ports 1081
#iptables -t nat -I OUTPUT -p tcp -m set --match-set myset dst -j REDIRECT --to-ports 1081
```

---

### Option B: nftables + nftset (dnsmasq >= 2.87)

#### 1. Create the nftables table, sets, and rules
```bash
nft add table inet glider
nft 'add set inet glider glider { type ipv4_addr; flags interval; }'
nft 'add set inet glider glider6 { type ipv6_addr; flags interval; }'
nft 'add chain inet glider prerouting { type nat hook prerouting priority dstnat + 1; policy accept; }'
nft 'add rule inet glider prerouting iifname "br-lan" meta l4proto tcp ip daddr @glider counter redirect to :1081'
# Optional: reject UDP/443 (QUIC/HTTP3) for matched proxy destinations so clients fall back to TCP
nft 'add chain inet glider forward { type filter hook forward priority filter - 1; policy accept; }'
nft 'add rule inet glider forward iifname "br-lan" ip daddr @glider udp dport 443 counter reject'
nft 'add rule inet glider forward iifname "br-lan" ip6 daddr @glider6 udp dport 443 counter reject'
```

You can also adapt [glider.nft.example](../../glider.nft.example) and manage its lifecycle automatically with [glider@.service](../../../deploy/systemd/glider@.service) or [deploy/openwrt/init.d/glider](../../../deploy/openwrt/init.d/glider).

#### 2. Configure dnsmasq
```bash
server=/example1.com/127.0.0.1#5353
nftset=/example1.com/4#inet#glider#glider,6#inet#glider#glider6
server=/example2.com/127.0.0.1#5353
nftset=/example2.com/4#inet#glider#glider,6#inet#glider#glider6
server=/example3.com/127.0.0.1#5353
nftset=/example4.com/4#inet#glider#glider,6#inet#glider#glider6
```

---

### When client requests network, the whole process:
1. All DNS requests for `example1.com` are forwarded to `glider` (`:5353`) by `dnsmasq`.
2. `glider` forwards DNS requests to `8.8.8.8:53` over TCP via forwarders.
3. The resolved IP address is added to the `ipset` or `nftables` set by `dnsmasq`.
4. All TCP requests to `example1.com` are redirected to `glider` (`:1081`) by `iptables` / `nftables`.
5. `glider` forwards the requests to `example1.com` via forwarders.
