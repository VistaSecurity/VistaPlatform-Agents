# Your first scan, in about five minutes

You will scan one device, your own router, and see which encryption it uses.
You do not need an account, a Vista Platform or any experience. Nothing is
installed and nothing is uploaded: the result is a file on your computer.

**Only scan networks and devices you own or have permission to scan.** Your
home router is a good first target. A school or work network is not yours to
scan unless the people who run it say yes.

Copy each block, paste it into the window, and press Enter.

- [Windows](#windows)
- [macOS](#macos)
- [Linux](#linux)

## Windows

Open the Start menu, type **PowerShell** and open **Windows PowerShell**.

**1. Download the sensor, check it and unpack it.**

```powershell
$F = "vista-sensor_7.3.2_windows_amd64"
$U = "https://github.com/VistaSecurity/VistaPlatform-Agents/releases/download/v7.3.2"
New-Item -ItemType Directory -Force "$HOME\vista-scan" | Out-Null
Set-Location "$HOME\vista-scan"
Invoke-WebRequest -UseBasicParsing "$U/$F.zip" -OutFile "$F.zip"
Invoke-WebRequest -UseBasicParsing "$U/SHA256SUMS" -OutFile SHA256SUMS
if (Select-String -Quiet "$((Get-FileHash "$F.zip").Hash)  $F.zip" SHA256SUMS) { "Download OK" } else { "STOP: the download is damaged. Delete it and try again." }
```

Carry on only if it says `Download OK`.

```powershell
Expand-Archive -Force "$F.zip" .
Set-Location $F
```

**2. Find your router's address.**

```powershell
$router = (Get-NetRoute -DestinationPrefix 0.0.0.0/0 | Sort-Object RouteMetric | Select-Object -First 1).NextHop
$router
```

**3. Scan it.** This usually takes less than 20 seconds.

```powershell
.\crypto-sensor.exe scan --target $router --depth quick --format csv --out results.csv
```

**4. Look at the results.**

```powershell
Import-Csv results.csv | Format-Table port, protocol, protocol_version, key_exchange
```

To open the whole file in your spreadsheet program, run `Invoke-Item results.csv`.

Next: [what the results mean](#what-the-results-mean).

## macOS

Press Command-Space, type **Terminal** and press Return.

**1. Download the sensor, check it and unpack it.**

```bash
F=vista-sensor_7.3.2_darwin_$(uname -m | sed 's/x86_64/amd64/')
U=https://github.com/VistaSecurity/VistaPlatform-Agents/releases/download/v7.3.2
mkdir -p ~/vista-scan && cd ~/vista-scan &&
curl -fLO $U/$F.tar.gz && curl -fLO $U/SHA256SUMS &&
grep "$F.tar.gz\$" SHA256SUMS | shasum -a 256 -c - &&
tar xzf $F.tar.gz && cd $F
```

You should see a line that ends in `OK`. If it says `FAILED`, stop, delete the
download and try again.

**2. Find your router's address.**

```bash
ROUTER=$(route -n get default | awk '/gateway/ {print $2}')
echo $ROUTER
```

**3. Scan it.** This usually takes less than 20 seconds.

```bash
./crypto-sensor scan --target $ROUTER --depth quick --format csv --out results.csv
```

**4. Look at the results.**

```bash
cut -d, -f4,6,7,9 results.csv | column -s, -t
```

To open the whole file in your spreadsheet program, run `open results.csv`.

Next: [what the results mean](#what-the-results-mean).

## Linux

Open a terminal.

**1. Download the sensor, check it and unpack it.**

```bash
F=vista-sensor_7.3.2_linux_$(uname -m | sed 's/x86_64/amd64/; s/aarch64/arm64/')
U=https://github.com/VistaSecurity/VistaPlatform-Agents/releases/download/v7.3.2
mkdir -p ~/vista-scan && cd ~/vista-scan &&
curl -fLO $U/$F.tar.gz && curl -fLO $U/SHA256SUMS &&
grep "$F.tar.gz\$" SHA256SUMS | sha256sum -c - &&
tar xzf $F.tar.gz && cd $F
```

You should see a line that ends in `OK`. If it says `FAILED`, stop, delete the
download and try again.

**2. Find your router's address.**

```bash
ROUTER=$(ip route | awk '/^default/ {print $3; exit}')
echo $ROUTER
```

**3. Scan it.** This usually takes less than 20 seconds.

```bash
./crypto-sensor scan --target $ROUTER --depth quick --format csv --out results.csv
```

**4. Look at the results.**

```bash
cut -d, -f4,6,7,9 results.csv | column -s, -t
```

To open the whole file in your spreadsheet program, run `xdg-open results.csv`.

## What the results mean

Each row is one open port: a numbered door on the device that answered. This
is part of a real result:

```text
port  protocol  protocol_version  key_exchange
22    SSH       SSH-2.0           mlkem768x25519-sha256
53
80
443   TLS       TLS 1.3           X25519MLKEM768
```

| Column | What it tells you |
|---|---|
| `protocol` | The kind of encryption found. **TLS** protects web pages; **SSH** protects remote logins. Blank means the port is open but no encryption was recognised there. |
| `protocol_version` | For TLS, **1.3** is the newest and **1.2** is still widely used. **1.0** and **1.1** are retired: look for a software update for the device. |
| `key_exchange` | How the two sides agreed on a secret key. A name with **`mlkem`** or **`sntrup761`** in it is post-quantum: designed to hold up against a future quantum computer as well as today's computers. Other names, such as `X25519` or `DH-ECP-384`, are not. |
| `certificate_not_after` | In the full file: the date the device's certificate expires. |

The sensor reports what it saw. It does not grade it, and a quick scan tries
only common ports, so something missing from the list is not proof that it is
not there.

## If something goes wrong

| What you see | What to do |
|---|---|
| `0 endpoint(s)` | Nothing answered on the common ports. Some routers are set up that way. Try another device you own, such as a printer: use its address in place of the router's in step 3. |
| `outside private address space; nothing was sent` | That address is on the public internet, not your home network. If you use a VPN, turn it off and start again from step 2. |
| macOS says it cannot check the app, or the scan never starts | You downloaded it with a browser. Use the commands in step 1 instead, or see [macOS: before the first run](standalone.md#macos-before-the-first-run). |
| Linux: `libpcap.so.0.8: cannot open shared object file` | A system library is missing. See [Linux: libpcap](#linux-libpcap) below. |
| `command not found` | You are in another folder. Start again from step 1, and keep the `./` (Windows: `.\`) in front of the name. |

### Linux: libpcap

This is about v7.3.2, the version step 1 downloads, and earlier ones. Later
versions scan without the library, and find it under either name when you watch
live traffic or read a capture file.

On Debian and Ubuntu, install it and go back to step 3:

```bash
sudo apt-get update && sudo apt-get install libpcap0.8
```

Fedora, RHEL, Rocky and Alma have the library under another name, which v7.3.2
does not look for. Install it, link the name it does look for in this folder
only, and go back to step 3:

```bash
sudo dnf install libpcap
ln -s /usr/lib64/libpcap.so.1 libpcap.so.0.8
export LD_LIBRARY_PATH=$PWD
```

## What to try next

- **Scan more of your network:** put a range in place of the router's address,
  for example `--target 192.168.1.0/24`. Add `--pace normal` to go faster.
- **Watch live traffic, or read a capture file:**
  [`standalone.md`](standalone.md#read-a-capture-file). Watching live traffic
  needs administrator rights, and on Windows [Npcap](https://npcap.com/#download);
  scanning needs neither.
- **Look at the computer you are on:** the device agent's
  [`host-inventory`](standalone.md#inventory-this-machine).
- **Check who made the download:** [`verify-release.md`](verify-release.md).
- **Keep results over time, with an assessment:** that is what
  [Vista Platform](https://www.vistasecurity.io) does; its Core edition is free
  of charge.

To remove everything, delete the `vista-scan` folder in your home folder.
