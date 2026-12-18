
## 9. Transparent Proxy without dnsmasq

PC Client -> Gateway with glider running(linux box) -> Upstream Forwarders -> Internet

#### In this mode, glider will act as the following roles:
1. A transparent proxy server
2. A dns forwarding server
3. An ipset or nftables set manager

so you don't need any external dns server in your network.

#### Glider Configuration
##### `glider.conf`
```bash
verbose=True

# as a redir proxy
listen=redir://:1081

# as a dns forwarding server
dns=:53
dnsserver=8.8.8.8:53
dnsserver=8.8.4.4:53

# specify rule files
rules-dir=rules.d
```

##### `office.rule`
```bash
# add your forwarders
forward=http://forwarder1:8080,socks5://forwarder2:1080
forward=http://1.1.1.1:8080
strategy=rr
check=http://www.msftconnecttest.com/connecttest.txt#expect=200

# specify a different dns server(if need)
dnsserver=208.67.222.222:53

# manage netfilter set: use ipset OR nftset (or both during migration)
ipset=glider
#nftset=glider

# specify destinations
include=office.list

domain=example1.com
domain=example2.com
# matches ip
ip=1.1.1.1
ip=2.2.2.2
# matches a ip net
cidr=192.168.100.0/24
cidr=172.16.100.0/24
```

##### `office.list`
```bash
# destinations list
domain=mycompany.com
domain=mycompany1.com
ip=4.4.4.4
ip=5.5.5.5
cidr=172.16.101.0/24
cidr=172.16.102.0/24
```

---

### Option A: iptables + ipset

#### 1. Create an ipset manually
```bash
ipset create glider hash:net
```

#### 2. Set `ipset=glider` in `office.rule`
`glider` creates/uses `glider` for IPv4 and `glider6` for IPv6, flushes them on startup, adds static `ip`/`cidr` entries, and dynamically inserts resolved IPs for rule domains.

#### 3. Configure iptables on your Linux gateway
```bash
iptables -t nat -I PREROUTING -p tcp -m set --match-set glider dst -j REDIRECT --to-ports 1081
iptables -t nat -I OUTPUT -p tcp -m set --match-set glider dst -j REDIRECT --to-ports 1081
```

---

### Option B: nftables + nftset

#### 1. Set `nftset=glider` in `office.rule`
Use `nftset=glider` instead of `ipset=glider` in rule files. `nftset` accepts `[[FAMILY/]TABLE/]NAME` (defaulting to `inet/glider/NAME`). `glider` creates/uses `NAME` (IPv4) and `NAME6` (IPv6) as `flags interval` sets, merges overlapping static `ip`/`cidr` ranges across rules pointing to the same set, flushes the sets on startup, and dynamically adds resolved IPs.

> Note: `glider` requires the parent nftables `table` (e.g. `table inet glider`) to already exist.

#### 2. Prepare `/etc/glider/glider.nft`
Use [glider.nft.example](../../glider.nft.example) as a starting point and adjust the top `define` variables (`LAN_IFS`, `DNS_PORT`, `REDIR_PORT`):

```nft
#!/usr/sbin/nft -f

define LAN_IFS = { "br-lan" }
define DNS_PORT = 53
define REDIR_PORT = 1081

table inet glider
delete table inet glider

table inet glider {
	set glider {
		type ipv4_addr
		flags interval
	}

	set glider6 {
		type ipv6_addr
		flags interval
	}

	chain prerouting {
		type nat hook prerouting priority dstnat + 1; policy accept;
		iifname $LAN_IFS meta l4proto { tcp, udp } th dport 53 counter redirect to :$DNS_PORT
		iifname $LAN_IFS meta l4proto tcp ip daddr @glider counter redirect to :$REDIR_PORT
	}

	chain forward {
		type filter hook forward priority filter - 1; policy accept;
		# Reject UDP/443 (QUIC/HTTP3) for matched proxy destinations so clients fall back to TCP
		iifname $LAN_IFS ip daddr @glider udp dport 443 counter reject
		iifname $LAN_IFS ip6 daddr @glider6 udp dport 443 counter reject
	}
}
```

- **IPv6 note**: `listen=redir://:1081` only handles IPv4. To proxy IPv6 with `ip6 daddr @glider6`, add a separate IPv6 listener such as `listen=redir6://:1082` in `glider.conf` and redirect `@glider6` TCP traffic to `:1082`.
- **Service lifecycle integration**:
  - **systemd** ([glider@.service](../../../deploy/systemd/glider@.service)): automatically loads `/etc/glider/<instance>.nft` on start and deletes `table inet <instance>` on stop.
  - **OpenWrt procd** ([deploy/openwrt/init.d/glider](../../../deploy/openwrt/init.d/glider)): automatically loads `/etc/glider/glider.nft` on start and deletes `table inet glider` on stop.
  - Load `glider.nft` *before* starting `glider` so `table inet glider` exists when `glider` populates `@glider`. Deleting `table inet glider` on stop immediately restores direct LAN connectivity.

#### 3. Coexisting with local dnsmasq (e.g. OpenWrt / Debian routers)
If `dnsmasq` already listens on `:53` for local/DHCP hostnames and upstream DNS:
1. Set `dns=:53000` and `dnsserver=127.0.0.1:53` in `glider.conf`.
2. Set `define DNS_PORT = 53000` in `/etc/glider/glider.nft` so LAN `:53` traffic on `$LAN_IFS` is redirected to `glider` (`:53000`), while `glider` queries `dnsmasq` (`127.0.0.1:53`) over `lo` without looping.
3. When `glider` is stopped, `table inet glider` is deleted and LAN `:53` traffic automatically falls back to `dnsmasq`.

---

#### Server DNS settings
Set server's nameserver to glider (when glider listens on `:53`):
```bash
echo nameserver 127.0.0.1 > /etc/resolv.conf
```

#### Client settings
Use the linux server's ip as your gateway.
Use the linux server's ip as your dns server.

#### When client requesting to access http://example1.com (in office.rule), the whole process:
DNS Resolving:
1. client sends a udp dns request to linux server, and glider will receive the request (on `:53` or redirected from `:53` to `:53000`)
2. upstream dns server choice: glider will lookup its rule config and find out the dns server to use for this domain (matched `example1.com` in `office.rule`, so `208.67.222.222:53` will be chosen)
3. glider uses the forwarder in `office.rule` to ask `208.67.222.222:53` for the resolve answers (dns over proxy).
4. glider updates its office rule config, adds the resolved ip address to it.
5. glider adds the resolved ip into ipset/nftset `glider`, and returns the dns answer to client.

Destination Accessing:
1. client sends http request to the resolved ip of `example1.com`.
2. linux gateway server will get the request (if UDP/443 is used, the `forward` rule rejects it so the client falls back to TCP/443).
3. iptables/nftables matches the ip in `glider` and redirects this TCP request to `:1081` (`glider`).
4. glider finds the ip in office rule, and then chooses a forwarder in `office.rule` to complete the request.
