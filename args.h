// args.h - checking the target IP given on the command line (or typed by the user).

#pragma once
#include <string>

bool isNumber(const std::string& text);                       // only digits, not empty
bool validateIP(const std::string& ip);                       // a.b.c.d with each part 0-255
bool resolveTarget(const std::string& text, std::string& ip); // "localhost" or valid IP -> ip
bool parseArgs(int argc, char* argv[], std::string& ip, std::string& error); // netscan <ip>
void printUsage();
