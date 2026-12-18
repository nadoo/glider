## OpenWrt Service (procd)

### Install

#### 1. copy binary file

```bash
cp glider /usr/bin/
chmod +x /usr/bin/glider
```

If you install the binary to another path (such as `/opt/glider/glider`), update `PROG` in `/etc/init.d/glider` accordingly.

#### 2. add config file: `/etc/glider/glider.conf`

```bash
mkdir -p /etc/glider/
cp ./config/glider.conf.example /etc/glider/glider.conf
```

#### 3. (optional) add nftables rules for transparent proxy: `/etc/glider/glider.nft`

If you use `nftset` for transparent proxying on OpenWrt fw4, copy the nftables template and adjust `LAN_IFS`, `DNS_PORT`, and `REDIR_PORT` at the top of the file:

```bash
cp ./config/glider.nft.example /etc/glider/glider.nft
```

When `/etc/glider/glider.nft` exists, `/etc/init.d/glider` automatically loads it before starting `glider` and deletes `table inet glider` on stop.

#### 4. install init script

```bash
cp deploy/openwrt/init.d/glider /etc/init.d/glider
chmod +x /etc/init.d/glider
```

If you also run an additional instance (such as `/etc/glider/server.conf`), uncomment the corresponding `start_instance` line in `/etc/init.d/glider`.

#### 5. enable and start service

```bash
/etc/init.d/glider enable
/etc/init.d/glider start
```

### Manage & Troubleshoot

```bash
# restart or stop service
/etc/init.d/glider restart
/etc/init.d/glider stop

# check procd service status
ubus call service list '{"name":"glider"}'

# inspect active nftables table and hit counters
nft list table inet glider

# view glider logs
logread -e glider
```

### Persist across sysupgrade

To keep glider files across OpenWrt firmware upgrades, add the paths you use to `/etc/sysupgrade.conf`:

```text
/usr/bin/glider
/etc/glider/
/etc/init.d/glider
```

See [init.d/glider](init.d/glider) and [glider.nft.example](../../config/glider.nft.example)
