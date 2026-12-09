# NetScan C++ - multi-threaded TCP port scanner

Run one command, get the open ports of a target:

```
netscan 10.10.11.5
```

It scans **all 65,535 TCP ports** (the ~77 best-known ports first), prints every open port
**the moment it is found**, reads each service's **banner**, works out which service it
really is, and ends with an Nmap-style table. Works on Windows, Linux and macOS.

> **Only scan systems you own or have permission to test** (your own devices, `127.0.0.1`,
> lab machines such as Hack The Box inside their rules). Scanning other people's systems can be illegal.

## Usage
```
netscan <ip>        scan the target
netscan             asks for the IP (interactive)
```
There are **no options**. Anything else (`netscan -p 80 <ip>`, `--help`, two arguments, a bad IP)
prints an error and the usage text, and exits with code 2. `localhost` is accepted as `127.0.0.1`.

Fixed settings (edit `config.h` if you ever want to change them): **64 threads**, **500 ms** timeout per port.
Colours switch on automatically when the output is a terminal.

Sample output (against local test services):
```
NetScan C++ - educational port scanner
Target: 127.0.0.1   Ports: 65535   Threads: 64   Timeout: 500 ms
Only scan systems you own or have permission to test.

Discovered open port 2121/tcp (FTP)
Discovered open port 22/tcp (SSH)
Discovered open port 9999/tcp (HTTP)

PORT      STATE  SERVICE        BANNER
21/tcp    open   FTP            220 DemoFTP ready
22/tcp    open   SSH            SSH-2.0-OpenSSH_8.2p1 Ubuntu-4ubuntu0.5
2121/tcp  open   FTP            220 (vsFTPd 3.0.3)
9999/tcp  open   HTTP           Server: DemoWeb/1.0

Scanned 65535 ports: 4 open, 65531 closed, 0 no answer (filtered)
```
*(Add your own screenshots of the HTB scan here for the report and GitHub.)*

## How the service is recognised
A port number is only a guess (an FTP server can run on 2121). So the scanner looks at the
**banner first**: `SSH-...` is SSH, `220 ... FTP` is FTP, `220 ... SMTP` is SMTP, `HTTP/` or
`Server:` is HTTP, `+OK` is POP3, `* OK` is IMAP, `RFB` is VNC. If there is no clear banner it
falls back to the port-number table (`services.cpp`), and finally to `unknown`.
A service that stays completely silent and is not on a well-known port (a custom app) shows as
`unknown`, but any text it sends is still printed in the BANNER column.

## Files
| File | Purpose |
|---|---|
| `main.cpp` | Gets the IP, scans all ports, prints the result |
| `config.h` | The two fixed settings: 64 threads, 500 ms timeout |
| `args.h/.cpp` | Checks the command line (exactly one argument) and the IP |
| `input.h/.cpp` | Interactive mode: asks for the IP until it is valid |
| `scanner.h/.cpp` | `scanPort` (non-blocking connect + select + banner) and `scanPorts` (thread pool + retry) |
| `services.h/.cpp` | Port table, `detectService` (banner first), `getScanOrder` (common ports first) |
| `output.h/.cpp` | Colours, live lines, progress, final table (thread-safe printing) |
| `platform.h` | All Windows/Linux differences (sockets, non-blocking mode, colours) |

## Build
**Windows (MinGW g++):** `build.bat`, or
`g++ -std=c++17 -O2 -pthread main.cpp args.cpp input.cpp output.cpp scanner.cpp services.cpp -o netscan.exe -lws2_32`
(`-lws2_32` must be at the END; MinGW must be a **POSIX-threads** build.)

**Visual Studio:** new Console App, add all `.cpp`/`.h` files, set *C++ Language Standard* to C++17.

**Linux / macOS:** `make`

**Run it from a terminal** in the folder with the program (cmd: `netscan 10.10.11.5`, PowerShell:
`.\netscan.exe 10.10.11.5`, Linux/macOS: `./netscan 10.10.11.5`). Double-clicking starts interactive mode.

## How it works (short)
1. **One port:** non-blocking `connect()`, then `select()` waits up to 500 ms. Handshake completes = **open**; refused = **closed**; silence = **no answer**.
2. **Banner:** listen first (SSH/FTP/SMTP speak first); if silent, send `HEAD / HTTP/1.0` (web servers wait to be asked).
3. **Speed:** ports go into a queue (common ports first); 64 worker threads take ports from it. A mutex protects the queue and results, an atomic counter tracks progress.
4. **Retry:** silent ports are checked once more with a 3x longer timeout (up to 1000 ports; more than that means a firewall, so the re-check is skipped).
5. **Self-connect guard:** on localhost the OS can connect a socket to itself; those false positives are detected and ignored.

## Time (estimates, not measurements)
* Target that **refuses** closed ports (most Linux boxes): answers are instant, a full scan takes seconds to about a minute.
* Target that **silently drops** packets (firewall): about `65535 x 0.5 s / 64` = **8.5 minutes** worst case. Common ports are scanned first, so key results appear in the first seconds.
* Local test on Linux (my machine): all 65,535 ports in about 2.4 s.

## Hack The Box demo checklist
1. Connect the HTB VPN and **spawn the machine before the session**; note its IP (it changes on every spawn).
2. Run `netscan <ip>` and keep talking while results appear live.
3. Scan the same IP with Nmap beforehand and compare open ports (good answer to "how did you verify it?").
4. Backup plan: a phone hotspot (some campus Wi-Fi blocks VPNs) **and** a screen recording.
5. Show an invalid input, for example `netscan 999.1.1.1` or `netscan -p 80 <ip>`.

## Limits
Numeric IPv4 only (no host names, no IPv6), TCP only, no HTTPS/TLS banners. On Windows, closed
localhost ports can answer slowly, so they may appear as "no answer" and be re-checked (localhost only).
Tested on Linux (g++ 13) including a ThreadSanitizer build with no data races found.
**Build and test it on Windows before your demo.**

## Troubleshooting
| Problem | Fix |
|---|---|
| `'thread' is not a member of 'std'` (MinGW) | Install a **POSIX-threads** MinGW build (MSYS2 `mingw-w64-x86_64-gcc` or winlibs "posix"). |
| `undefined reference to WSAStartup` | Put `-lws2_32` at the **end** of the g++ command. |
| Colour codes like `←[32m` appear | Use Windows Terminal or a Windows 10+ console. |
| Nothing found on an HTB machine | Check the VPN is up and the IP answers a ping; the machine may need a minute after spawning. |
| A port shows `unknown` | The service is silent and not on a well-known port; read the BANNER column, or check what runs on it. |

## Acknowledgements
Written with help from Claude (AI assistant by Anthropic), as noted at the top of every source file. The author reviewed the code and can explain it. Add any tutorials or videos you used here and in your report.
