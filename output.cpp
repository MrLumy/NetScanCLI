// output.cpp - printing. Several threads may print at the same time (live lines), so every
// function takes the SAME mutex: lines can never be mixed up or cut in half.
#include "output.h"
#include "services.h"
#include <iomanip>   // std::setw, std::left
#include <iostream>
#include <mutex>

namespace ui
{
    static std::mutex g_outMutex;          // only one thread may print at a time
    static bool g_color = false;           // are colours allowed?
    static bool g_progressShown = false;   // is a progress line currently on screen?

    // ANSI escape codes: the terminal turns them into colours. "" when colours are off.
    static const char* GREEN  () { return g_color ? "\033[32m" : ""; }
    static const char* YELLOW () { return g_color ? "\033[33m" : ""; }
    static const char* CYAN   () { return g_color ? "\033[36m" : ""; }
    static const char* BOLD   () { return g_color ? "\033[1m"  : ""; }
    static const char* DIM    () { return g_color ? "\033[2m"  : ""; }
    static const char* RESET  () { return g_color ? "\033[0m"  : ""; }

    // Erase the progress line (caller must already hold the mutex).
    static void clearProgressLocked()
    {
        if (g_progressShown)                                  // only if something is there
        {
            std::cout << "\r" << std::string(60, ' ') << "\r"; // overwrite with spaces, go back to column 0
            g_progressShown = false;
        }
    }

    void init(bool useColor) { g_color = useColor; }

    void printHeader(const std::string& ip, int portCount, int threads, int timeoutMs)
    {
        std::lock_guard<std::mutex> lock(g_outMutex);
        std::cout << BOLD() << "NetScan C++" << RESET() << " - educational port scanner\n"
                  << "Target: " << CYAN() << ip << RESET()
                  << "   Ports: " << portCount
                  << "   Threads: " << threads
                  << "   Timeout: " << timeoutMs << " ms\n"
                  << YELLOW() << "Only scan systems you own or have permission to test." << RESET() << "\n\n";
    }

    void printDiscovered(const ScanResult& r)
    {
        std::lock_guard<std::mutex> lock(g_outMutex);         // lock released at the closing brace
        clearProgressLocked();                                // do not print on top of the progress line
        std::cout << GREEN() << "Discovered open port " << r.port << "/tcp" << RESET()
                  << " (" << detectService(r.port, r.banner) << ")\n" << std::flush;
    }

    void printProgress(int done, int total)
    {
        std::lock_guard<std::mutex> lock(g_outMutex);
        int percent = total > 0 ? done * 100 / total : 100;
        std::cout << "\r" << DIM() << "Scanning... " << percent << "% (" << done << "/" << total << ")"
                  << RESET() << std::flush;                   // \r = back to the start of the line
        g_progressShown = true;
    }

    void printStatus(const std::string& message)
    {
        std::lock_guard<std::mutex> lock(g_outMutex);
        clearProgressLocked();
        std::cout << YELLOW() << message << RESET() << "\n" << std::flush;
    }

    void finishProgress()
    {
        std::lock_guard<std::mutex> lock(g_outMutex);
        clearProgressLocked();
    }

    void printTable(const ScanReport& report)
    {
        std::lock_guard<std::mutex> lock(g_outMutex);
        clearProgressLocked();
        std::cout << "\n";

        if (report.open.empty())
        {
            std::cout << YELLOW() << "No open ports found." << RESET() << "\n";
        }
        else
        {
            // Header row. setw(n) pads the NEXT item to n characters; left = align left.
            std::cout << BOLD() << std::left << std::setw(10) << "PORT" << std::setw(7) << "STATE"
                      << std::setw(15) << "SERVICE" << "BANNER" << RESET() << "\n";

            for (const ScanResult& r : report.open)           // one row per open port
            {
                std::string portText = std::to_string(r.port) + "/tcp";
                std::cout << std::left << std::setw(10) << portText
                          << GREEN() << std::setw(7) << "open" << RESET()
                          << std::setw(15) << detectService(r.port, r.banner)
                          << r.banner << "\n";
            }
        }

        std::cout << "\nScanned " << report.total << (report.total == 1 ? " port: " : " ports: ")
                  << report.open.size() << " open, "
                  << report.closed << " closed, "
                  << report.noAnswer << " no answer (filtered)\n";
    }
}
