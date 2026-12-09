// main.cpp - reads the target, scans ALL ports, prints the result.

#include "platform.h"      // first: socket headers
#include "args.h"
#include "config.h"
#include "input.h"
#include "output.h"
#include "scanner.h"
#include "services.h"

#include <iostream>
#include <string>

int main(int argc, char* argv[])
{
    std::string ip;
    std::string error;

    if (argc == 1)                          // no argument: ask for the IP
    {
        std::cout << "NetScan C++ - type the target IP (or run: netscan <ip>)\n\n";
        ip = askIP();
        std::cout << "\n";
    }
    else if (!parseArgs(argc, argv, ip, error))   // exactly one argument expected
    {
        std::cerr << "Error: " << error << "\n\n";
        printUsage();
        return 2;                           // 2 = wrong usage
    }

    ui::init(enableColors());               // colours only if the terminal supports them

    if (!netInit())                         // start the network library (needed on Windows)
    {
        std::cerr << "Error: could not start the network library.\n";
        return 1;
    }

    std::vector<int> ports = getScanOrder();   // ALL ports, common ports first
    ui::printHeader(ip, static_cast<int>(ports.size()), SCAN_THREADS, SCAN_TIMEOUT_MS);

    ScanCallbacks callbacks;                // tell the scanner which functions to call
    callbacks.onOpen     = ui::printDiscovered;
    callbacks.onProgress = ui::printProgress;
    callbacks.onStatus   = ui::printStatus;

    ScanReport report = scanPorts(ip, ports, SCAN_THREADS, SCAN_TIMEOUT_MS, callbacks);

    ui::finishProgress();                   // remove the progress line
    ui::printTable(report);                 // final Nmap-style table

    netCleanup();
    return 0;
}
