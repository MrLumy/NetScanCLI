// services.h - service names (from the port number AND from the banner) and the scan order.

#pragma once
#include <string>
#include <vector>

std::string getServiceName(int port);   // e.g. 80 -> "HTTP", unknown port -> "unknown"
std::string detectService(int port, const std::string& banner);  // service from the BANNER, else from the port number
std::vector<int> getScanOrder();        // ALL ports 1-65535: common ports first, then the rest
