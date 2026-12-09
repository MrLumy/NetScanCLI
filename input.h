// input.h - interactive mode (used when netscan is started without arguments).
#pragma once
#include <string>

std::string readLine(const std::string& prompt);   // read one trimmed line; exits if input is closed
std::string askIP();                               // ask until a valid IP (or localhost) is typed
