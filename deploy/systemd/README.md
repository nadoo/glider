## Service

### Install

#### 1. copy binary file

```bash
cp glider /usr/bin/
```

#### 2. add service file

```bash
# copy service file to systemd
cp deploy/systemd/glider@.service /etc/systemd/system/
systemctl daemon-reload
```

#### 3. add config file: ***glider***.conf

```bash
# copy config file to /etc/glider/
mkdir -p /etc/glider/
cp ./config/glider.conf.example /etc/glider/glider.conf
```

#### 4. (optional) add nftables rules for transparent proxy: ***glider***.nft

If you use `nftset` for transparent proxying, copy the nftables template and adjust `LAN_IFS`, `DNS_PORT`, and `REDIR_PORT` at the top of the file:

```bash
cp ./config/glider.nft.example /etc/glider/glider.nft
```

When `/etc/glider/<instance>.nft` exists, `glider@<instance>.service` automatically loads it before starting `glider` and deletes `table inet <instance>` after stopping. Instances without a corresponding `.nft` file (such as `glider@server`) are unaffected.

#### 5. enable and start service: glider@***glider***

```bash
# enable and start service
systemctl enable glider@glider
systemctl start glider@glider
```

See [glider@.service](glider%40.service) and [glider.nft.example](../../config/glider.nft.example)
