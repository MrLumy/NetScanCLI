// output.h - everything that is printed: colours, live lines, progress and the final table.
#pragma once
#include <string>
#include "scanner.h"

namespace ui
{
    void init(bool useColor);                                   // turn colours on or off
    void printHeader(const std::string& ip, int portCount, int threads, int timeoutMs);
    void printDiscovered(const ScanResult& r);                  // live line when a port is found
    void printProgress(int done, int total);                    // "Scanning... 45%" on one line
    void printStatus(const std::string& message);               // a short yellow message
    void finishProgress();                                      // erase the progress line
    void printTable(const ScanReport& report);                  // Nmap-style result table
}
