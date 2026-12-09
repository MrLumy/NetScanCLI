// services.cpp - ONE table is used for service names AND for the "common ports" list.
#include "services.h"
#include <cctype>   // std::toupper
#include <map>

// serviceTable(): builds the table once (static) and returns a read-only reference.
static const std::map<int, std::string>& serviceTable()
{
    static const std::map<int, std::string> table = {
        {20, "FTP-data"},   {21, "FTP"},        {22, "SSH"},        {23, "Telnet"},
        {25, "SMTP"},       {53, "DNS"},        {69, "TFTP"},       {79, "Finger"},
        {80, "HTTP"},       {88, "Kerberos"},   {110, "POP3"},      {111, "RPCbind"},
        {113, "Ident"},     {119, "NNTP"},      {123, "NTP"},       {135, "MSRPC"},
        {137, "NetBIOS-NS"},{138, "NetBIOS-DGM"},{139, "NetBIOS-SSN"},{143, "IMAP"},
        {161, "SNMP"},      {179, "BGP"},       {389, "LDAP"},      {443, "HTTPS"},
        {445, "SMB"},       {464, "kpasswd"},   {465, "SMTPS"},     {514, "Syslog"},
        {515, "LPD"},       {548, "AFP"},       {587, "Submission"},{593, "HTTP-RPC"},
        {631, "IPP"},       {636, "LDAPS"},     {873, "rsync"},     {902, "VMware"},
        {993, "IMAPS"},     {995, "POP3S"},     {1080, "SOCKS"},    {1099, "Java-RMI"},
        {1433, "MSSQL"},    {1521, "Oracle"},   {1723, "PPTP"},     {2049, "NFS"},
        {2181, "ZooKeeper"},{2375, "Docker"},   {2376, "Docker-TLS"},{3000, "HTTP-dev"},
        {3128, "Squid"},    {3268, "LDAP-GC"},  {3269, "LDAPS-GC"}, {3306, "MySQL"},
        {3389, "RDP"},      {4369, "EPMD"},     {5000, "HTTP-alt"}, {5060, "SIP"},
        {5432, "PostgreSQL"},{5601, "Kibana"},  {5672, "AMQP"},     {5900, "VNC"},
        {5985, "WinRM"},    {5986, "WinRM-SSL"},{6000, "X11"},      {6379, "Redis"},
        {7001, "WebLogic"}, {8000, "HTTP-alt"}, {8008, "HTTP-alt"}, {8080, "HTTP-alt"},
        {8081, "HTTP-alt"}, {8443, "HTTPS-alt"},{8888, "HTTP-alt"}, {9000, "HTTP-alt"},
        {9090, "HTTP-alt"}, {9200, "Elasticsearch"},{10000, "Webmin"},{11211, "Memcached"},
        {27017, "MongoDB"}
    };
    return table;
}

std::string getServiceName(int port)
{
    const auto& table = serviceTable();
    auto it = table.find(port);                      // find() does not insert, unlike table[port]
    return it != table.end() ? it->second : "unknown";
}

// ---------------------------------------------------------------------------
// detectService: the port number is only a GUESS (an FTP server can run on port 2121).
// The banner is what the service really says, so we look at it first.
// ---------------------------------------------------------------------------
static std::string toUpper(std::string text)
{
    for (char& c : text) c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
    return text;
}

static bool startsWith(const std::string& text, const std::string& prefix)
{
    return text.compare(0, prefix.size(), prefix) == 0;   // compare the first characters only
}

std::string detectService(int port, const std::string& banner)
{
    std::string up = toUpper(banner);                     // upper case: "vsFTPd" and "VSFTPD" both match

    if (startsWith(up, "SSH-"))   return "SSH";           // e.g. SSH-2.0-OpenSSH_8.2p1
    if (startsWith(up, "RFB "))   return "VNC";
    if (startsWith(up, "+OK"))    return "POP3";
    if (startsWith(up, "* OK"))   return "IMAP";
    if (startsWith(up, "HTTP/") || startsWith(up, "SERVER:")) return "HTTP";

    if (startsWith(up, "220"))                            // "220" is the greeting of FTP AND SMTP servers
    {
        if (up.find("SMTP") != std::string::npos) return "SMTP";   // also matches ESMTP
        if (up.find("FTP") != std::string::npos || up.find("FILEZILLA") != std::string::npos)
            return "FTP";                                          // vsFTPd, ProFTPD, Pure-FTPd ...
    }

    return getServiceName(port);                          // no clear banner: guess from the port number
}

// ---------------------------------------------------------------------------
// getScanOrder: every port 1-65535, but the common ports come FIRST so the useful
// results appear within seconds even though the full scan takes longer.
// ---------------------------------------------------------------------------
std::vector<int> getScanOrder()
{
    std::vector<int> order;
    order.reserve(65535);

    for (const auto& entry : serviceTable())              // 1) the common ports (the map is sorted)
        order.push_back(entry.first);

    for (int port = 1; port <= 65535; port++)             // 2) every other port, ascending
        if (serviceTable().count(port) == 0)              // skip ports already added in step 1
            order.push_back(port);

    return order;
}
