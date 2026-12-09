// scanner.cpp - the heart of NetScan C++.
//
// ONE PORT ("TCP connect scan"):
//   1. create a socket and make it NON-blocking
//   2. connect(): the OS starts the TCP handshake (SYN -> SYN-ACK -> ACK)
//   3. select() waits up to <timeout> for the handshake to finish
//        handshake completes      -> Open
//        target answers with RST  -> Closed
//        no answer in time        -> Timeout
//   4. if Open, read a "banner" (the service's self-description)
//
// MANY PORTS: a thread pool. All ports go into a queue (common ports first) and N
// worker threads keep taking the next port until the queue is empty.
#include "platform.h"      // first: socket headers (Windows/Linux)
#include "scanner.h"

#include <algorithm>   // std::sort, std::min, std::max
#include <atomic>      // std::atomic: counter that is safe to change from many threads
#include <chrono>      // std::chrono::milliseconds
#include <cstring>     // std::strlen
#include <mutex>       // std::mutex, std::lock_guard
#include <queue>       // std::queue: the ports still to scan
#include <thread>      // std::thread, std::this_thread::sleep_for

static const int BANNER_MIN_WAIT_MS = 400;   // minimum time we wait for a service to speak
static const int MAX_RETRY_PORTS    = 1000;  // re-check at most this many silent ports
static const int RETRY_MULTIPLIER   = 3;     // the re-check waits 3 times longer

// ---------------------------------------------------------------------------
// waitReadable: wait up to timeoutMs until data can be read from socket s.
// ---------------------------------------------------------------------------
static bool waitReadable(socket_t s, int timeoutMs)
{
    fd_set readSet;                           // the set of sockets we watch
    FD_ZERO(&readSet);                        // start empty
    FD_SET(s, &readSet);                      // add our socket

    timeval tv;                               // timeout = seconds + microseconds
    tv.tv_sec  = timeoutMs / 1000;
    tv.tv_usec = (timeoutMs % 1000) * 1000;

    // select() sleeps until the socket is readable OR the time is over.
    int ready = select(static_cast<int>(s) + 1, &readSet, nullptr, nullptr, &tv);
    return ready > 0;                         // >0 readable, 0 timeout, <0 error
}

// readSome: wait up to waitMs, then read what arrived (up to 511 bytes). "" if nothing.
static std::string readSome(socket_t s, int waitMs)
{
    if (!waitReadable(s, waitMs)) return "";
    char buffer[512];
    int n = recv(s, buffer, sizeof(buffer) - 1, 0);   // n = number of bytes received
    if (n <= 0) return "";                            // 0 = peer closed, <0 = error
    return std::string(buffer, n);                    // build a string from exactly n bytes
}

// cleanBanner: reduce the raw reply to ONE short printable line.
//   HTTP -> the "Server:" header line; everything else -> the first line.
static std::string cleanBanner(const std::string& raw)
{
    std::string line;
    size_t pos = raw.find("Server:");
    if (pos != std::string::npos)                         // an HTTP Server header exists
    {
        size_t end = raw.find_first_of("\r\n", pos);
        line = raw.substr(pos, end == std::string::npos ? std::string::npos : end - pos);
    }
    else                                                  // otherwise use the first line
    {
        size_t end = raw.find_first_of("\r\n");
        line = raw.substr(0, end);
    }
    while (!line.empty() && line.back() == ' ') line.pop_back();   // remove trailing spaces
    if (line.size() > 60) line = line.substr(0, 60);               // keep the table tidy
    for (char& c : line)                                           // replace unprintable bytes
        if (c < 32 || c > 126) c = '.';
    return line;
}

// grabBanner: services like SSH, FTP and SMTP speak FIRST, so we listen first.
// Web servers stay silent until asked, so if nothing arrives we send a tiny HTTP request.
static std::string grabBanner(socket_t s, int timeoutMs)
{
    int wait = std::max(BANNER_MIN_WAIT_MS, timeoutMs / 2);   // how long we listen
    std::string raw = readSome(s, wait);                      // 1) does the service greet us?
    if (raw.empty())                                          // 2) silent: maybe a web server
    {
        const char* request = "HEAD / HTTP/1.0\r\n\r\n";      // ask for the headers only
        send(s, request, static_cast<int>(std::strlen(request)), SEND_FLAGS);
        raw = readSome(s, wait);
    }
    return cleanBanner(raw);
}

// ---------------------------------------------------------------------------
// isSelfConnect: when scanning localhost, the OS can choose the SAME number for our own
// source port as the port we scan, and the socket then connects to ITSELF ("TCP simultaneous
// open"). That is not a real service, so we detect it: local port == target port.
// ---------------------------------------------------------------------------
static bool isSelfConnect(socket_t s, const sockaddr_in& target)
{
    sockaddr_in local{};
    socklen_t len = sizeof(local);
    if (getsockname(s, reinterpret_cast<sockaddr*>(&local), &len) != 0)   // our own end of the connection
        return false;
    return local.sin_port == target.sin_port && local.sin_addr.s_addr == target.sin_addr.s_addr;
}

// ---------------------------------------------------------------------------
// scanPort: check ONE port.
// ---------------------------------------------------------------------------
ScanResult scanPort(const std::string& ip, int port, int timeoutMs)
{
    ScanResult result;
    result.port  = port;
    result.state = PortState::Closed;           // assume closed until proven otherwise

    socket_t s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);   // TCP over IPv4
    if (s == INVALID_SOCK) return result;

    if (!setNonBlocking(s, true))               // connect() must not block
    {
        CLOSE_SOCKET(s);
        return result;
    }

    sockaddr_in addr{};                                         // where to connect
    addr.sin_family = AF_INET;
    addr.sin_port   = htons(static_cast<unsigned short>(port)); // port in network byte order
    if (inet_pton(AF_INET, ip.c_str(), &addr.sin_addr) != 1)    // text IP -> binary; 1 = success
    {
        CLOSE_SOCKET(s);
        return result;
    }

    int rc  = connect(s, reinterpret_cast<sockaddr*>(&addr), sizeof(addr));   // start the handshake
    int err = LAST_SOCK_ERROR();                                // save the error code immediately

    if (rc == 0)                                // connected at once (common for localhost)
    {
        result.state = PortState::Open;
    }
    else if (err == WOULD_BLOCK_ERROR)          // handshake running: wait for the outcome
    {
        fd_set writeSet, errorSet;
        FD_ZERO(&writeSet); FD_SET(s, &writeSet);   // becomes writable when connect succeeds
        FD_ZERO(&errorSet); FD_SET(s, &errorSet);   // Windows reports a REFUSED connect here

        timeval tv;
        tv.tv_sec  = timeoutMs / 1000;
        tv.tv_usec = (timeoutMs % 1000) * 1000;

        int ready = select(static_cast<int>(s) + 1, nullptr, &writeSet, &errorSet, &tv);
        if (ready > 0)                          // something happened: success or refusal
        {
            int soError = 0;                    // 0 = connected, otherwise the failure reason
            socklen_t len = sizeof(soError);
            getsockopt(s, SOL_SOCKET, SO_ERROR, reinterpret_cast<char*>(&soError), &len);
            if (soError == 0) result.state = PortState::Open;   // else it stays Closed
        }
        else if (ready == 0)                    // the time ran out and nobody answered
        {
            result.state = PortState::Timeout;
        }
    }
    // any other error (for example "connection refused" right away) -> Closed

    if (result.state == PortState::Open && isSelfConnect(s, addr))
        result.state = PortState::Closed;           // we only connected to ourselves: not a real service

    if (result.state == PortState::Open)
        result.banner = grabBanner(s, timeoutMs);   // read the service's greeting

    CLOSE_SOCKET(s);                            // ALWAYS close the socket
    return result;
}

// ---------------------------------------------------------------------------
// runPass: scan 'ports' once with a thread pool.
//   open ports   -> appended to openOut (and cb.onOpen is called at once)
//   silent ports -> appended to timedOutOut
//   refused      -> counted in closedOut
// ---------------------------------------------------------------------------
static void runPass(const std::string& ip, const std::vector<int>& ports, int threadCount,
                    int timeoutMs, const ScanCallbacks& cb, std::vector<ScanResult>& openOut,
                    std::vector<int>& timedOutOut, int& closedOut)
{
    std::queue<int> queue;                        // work list, in the order we were given
    for (int p : ports) queue.push(p);

    const int total = static_cast<int>(ports.size());
    std::mutex queueMutex;                        // protects 'queue'
    std::mutex resultsMutex;                      // protects openOut, timedOutOut, closedOut
    std::atomic<int> scanned(0);                  // finished ports (atomic: safe without a mutex)

    // The job of every worker thread (a lambda; [&] = use the variables above by reference).
    auto worker = [&]()
    {
        while (true)                              // keep working until the queue is empty
        {
            int port;
            {   // --- the lock exists only inside this block ---
                std::lock_guard<std::mutex> lock(queueMutex);
                if (queue.empty()) return;        // nothing left: this worker is done
                port = queue.front();             // take the next port...
                queue.pop();                      // ...and remove it from the queue
            }   // --- lock released: other workers can take ports while we scan ---

            ScanResult r = scanPort(ip, port, timeoutMs);   // slow network work, OUTSIDE the lock

            {
                std::lock_guard<std::mutex> lock(resultsMutex);   // protect the shared results
                if (r.state == PortState::Open)         openOut.push_back(r);
                else if (r.state == PortState::Timeout) timedOutOut.push_back(port);
                else                                    closedOut++;
            }
            if (r.state == PortState::Open && cb.onOpen)    // live printing (after the lock)
                cb.onOpen(r);

            scanned++;                                // atomic increment
        }
    };

    int workers = std::min(threadCount, total);       // never more threads than ports
    std::vector<std::thread> threads;
    for (int i = 0; i < workers; i++)
        threads.emplace_back(worker);                 // creates a thread that starts running 'worker'

    while (scanned < total)                           // the main thread only reports progress
    {
        if (cb.onProgress) cb.onProgress(scanned, total);
        std::this_thread::sleep_for(std::chrono::milliseconds(100));
    }
    if (cb.onProgress) cb.onProgress(total, total);

    for (std::thread& t : threads)                    // wait until every worker has finished
        t.join();
}

// ---------------------------------------------------------------------------
// scanPorts: pass 1 with the normal timeout, then ONE re-check of the silent ports
// with a longer timeout (a slow link can make an open port look silent).
// ---------------------------------------------------------------------------
ScanReport scanPorts(const std::string& ip, const std::vector<int>& ports,
                     int threadCount, int timeoutMs, const ScanCallbacks& cb)
{
    ScanReport report;
    report.total = static_cast<int>(ports.size());

    std::vector<int> timedOut;
    runPass(ip, ports, threadCount, timeoutMs, cb, report.open, timedOut, report.closed);

    if (!timedOut.empty())
    {
        if (static_cast<int>(timedOut.size()) <= MAX_RETRY_PORTS)
        {
            std::sort(timedOut.begin(), timedOut.end());
            int slowTimeout = std::min(timeoutMs * RETRY_MULTIPLIER, 10000);
            if (cb.onStatus)
                cb.onStatus(std::to_string(timedOut.size()) + " port(s) did not answer. Re-checking them with a longer timeout ("
                            + std::to_string(slowTimeout) + " ms)...");

            std::vector<int> stillSilent;
            runPass(ip, timedOut, threadCount, slowTimeout, cb, report.open, stillSilent, report.closed);
            report.noAnswer = static_cast<int>(stillSilent.size());
        }
        else                                          // too many: a re-check would take too long
        {
            if (cb.onStatus)
                cb.onStatus(std::to_string(timedOut.size()) + " ports did not answer (probably a firewall). Skipping the slow re-check.");
            report.noAnswer = static_cast<int>(timedOut.size());
        }
    }

    // Threads finish in random order, so sort the open ports for a clean table.
    std::sort(report.open.begin(), report.open.end(),
              [](const ScanResult& a, const ScanResult& b) { return a.port < b.port; });
    return report;
}
