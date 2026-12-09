// scanner.h - the scanning engine (sockets + thread pool).
#pragma once
#include <functional>
#include <string>
#include <vector>

// What happened when we tried to connect to ONE port.
enum class PortState
{
    Open,      // the TCP handshake completed
    Closed,    // the target refused the connection (RST) or the connect failed
    Timeout    // no answer at all before the timeout (typical for a firewall that drops packets)
};

struct ScanResult
{
    int         port   = 0;
    PortState   state  = PortState::Closed;
    std::string banner;      // short text the service sent about itself ("" if none)
};

// Summary of a whole scan.
struct ScanReport
{
    std::vector<ScanResult> open;   // open ports, sorted by port number
    int total    = 0;               // how many ports were checked
    int closed   = 0;               // refused
    int noAnswer = 0;               // still silent after the slow re-check (filtered)
};

// Functions the scanner calls while it works, so it does not need to know how output looks.
struct ScanCallbacks
{
    std::function<void(const ScanResult&)>   onOpen;      // an open port was just found (live printing)
    std::function<void(int, int)>            onProgress;  // done, total
    std::function<void(const std::string&)> onStatus;     // short message (e.g. "re-checking slow ports")
};

// Check ONE port. Waits at most timeoutMs milliseconds for the connection.
ScanResult scanPort(const std::string& ip, int port, int timeoutMs);

// Check all ports in the given ORDER using threadCount worker threads.
// Ports that did not answer are re-checked once with a longer timeout.
ScanReport scanPorts(const std::string& ip, const std::vector<int>& ports,
                     int threadCount, int timeoutMs, const ScanCallbacks& cb);
