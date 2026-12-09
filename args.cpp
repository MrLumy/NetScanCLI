// args.cpp - the program has NO options: the only accepted command is  netscan <ip>
#include "args.h"
#include "config.h"
#include <cctype>      // std::isdigit
#include <iostream>
#include <sstream>     // std::stringstream: cut text at a separator

bool isNumber(const std::string& text)
{
    if (text.empty()) return false;
    for (char c : text)                                    // loop over every character
        if (!std::isdigit(static_cast<unsigned char>(c))) return false;
    return true;
}

bool validateIP(const std::string& ip)
{
    std::stringstream ss(ip);
    std::string part;
    int count = 0;
    while (std::getline(ss, part, '.'))                    // cut the text at every '.'
    {
        count++;
        if (!isNumber(part) || part.size() > 3) return false;   // 1-3 digits only
        if (std::stoi(part) > 255) return false;                // each part max 255
    }
    return count == 4 && ip.back() != '.';                 // exactly 4 parts, no trailing dot
}

bool resolveTarget(const std::string& text, std::string& ip)
{
    if (text == "localhost") { ip = "127.0.0.1"; return true; }
    if (validateIP(text))    { ip = text;        return true; }
    return false;
}

// parseArgs: accepts exactly ONE argument, the target. Anything else is an error.
bool parseArgs(int argc, char* argv[], std::string& ip, std::string& error)
{
    if (argc != 2)                                         // program name + exactly one argument
    {
        error = "NetScan has no options. Give just the target IP, for example: netscan 10.10.11.5";
        return false;
    }

    std::string arg = argv[1];
    if (!arg.empty() && arg[0] == '-')                     // things like -p or --help
    {
        error = "NetScan has no options ('" + arg + "'). Give just the target IP, for example: netscan 10.10.11.5";
        return false;
    }
    if (!resolveTarget(arg, ip))
    {
        error = "'" + arg + "' is not a valid IPv4 address (example: 10.10.11.5)";
        return false;
    }
    return true;
}

void printUsage()
{
    std::cout << "Usage:\n"
              << "  netscan <ip>      scan the target\n"
              << "  netscan           asks for the IP\n"
              << "Example: netscan 10.10.11.5\n"
              << "Scans all 65535 TCP ports (common ports first) with " << SCAN_THREADS << " threads.\n"
              << "Only scan systems you own or have permission to test.\n";
}
