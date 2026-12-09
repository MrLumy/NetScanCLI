// input.cpp - asks the user for the IP and repeats until the answer is valid.

#include "input.h"
#include "args.h"
#include <cstdlib>   // std::exit
#include <iostream>

std::string readLine(const std::string& prompt)
{
    std::cout << prompt;
    std::string line;
    if (!std::getline(std::cin, line))        // fails when input is closed (Ctrl+Z / Ctrl+D / end of pipe)
    {
        std::cout << "\nInput closed. Bye.\n";
        std::exit(0);                         // stop instead of asking forever
    }
    size_t first = line.find_first_not_of(" \t\r\n");   // trim spaces at both ends
    if (first == std::string::npos) return "";
    size_t last = line.find_last_not_of(" \t\r\n");
    return line.substr(first, last - first + 1);
}

std::string askIP()
{
    while (true)                                           // repeat until the IP is valid
    {
        std::string text = readLine("Target IP (or localhost): ");
        std::string ip;
        if (resolveTarget(text, ip)) return ip;
        std::cout << "  Invalid IP. Example: 10.10.11.5\n";
    }
}
