// platform.h
// ---------------------------------------------------------------------------
// The ONLY file that knows whether we run on Windows or Linux/macOS.
// Every other file uses the names defined here (socket_t, CLOSE_SOCKET,
// netInit, setNonBlocking, enableColors ...), so the rest of the project is
// identical on both systems.
//   Windows       -> "Winsock" (winsock2.h)
//   Linux / macOS -> normal POSIX socket headers
// ---------------------------------------------------------------------------
#pragma once

#ifdef _WIN32                          // defined automatically by Windows compilers
    #define WIN32_LEAN_AND_MEAN        // skip rarely used Windows headers (avoids a Winsock conflict)
    #include <winsock2.h>              // socket(), connect(), select(), send(), recv() ...
    #include <ws2tcpip.h>              // inet_pton() and socklen_t
    #pragma comment(lib, "ws2_32.lib") // Visual Studio: link Winsock (g++ uses -lws2_32 instead)

    typedef SOCKET socket_t;                    // a socket handle is called SOCKET on Windows
    #define INVALID_SOCK INVALID_SOCKET         // value that means "socket() failed"
    #define CLOSE_SOCKET(s) closesocket(s)      // Windows closes sockets with closesocket()
    #define LAST_SOCK_ERROR() WSAGetLastError() // error code of the last socket call
    #define WOULD_BLOCK_ERROR WSAEWOULDBLOCK    // "connect started but not finished yet"
    #define SEND_FLAGS 0                        // no special flags needed on Windows

    #ifndef ENABLE_VIRTUAL_TERMINAL_PROCESSING  // older MinGW headers do not define it
        #define ENABLE_VIRTUAL_TERMINAL_PROCESSING 0x0004
    #endif
#else
    #include <sys/types.h>
    #include <sys/socket.h>   // socket(), connect(), send(), recv()
    #include <netinet/in.h>   // sockaddr_in
    #include <arpa/inet.h>    // inet_pton(), htons()
    #include <sys/select.h>   // select(), fd_set
    #include <unistd.h>       // close(), isatty()
    #include <fcntl.h>        // fcntl() to switch a socket to non-blocking mode
    #include <cerrno>         // errno = last error number

    typedef int socket_t;                     // a socket handle is just an int on Linux
    #define INVALID_SOCK (-1)                 // socket() returns -1 on failure
    #define CLOSE_SOCKET(s) close(s)          // Linux closes sockets with close()
    #define LAST_SOCK_ERROR() errno           // error code of the last call
    #define WOULD_BLOCK_ERROR EINPROGRESS     // "connect started but not finished yet"
    #ifdef MSG_NOSIGNAL
        #define SEND_FLAGS MSG_NOSIGNAL       // do not kill the program if the peer hung up
    #else
        #define SEND_FLAGS 0                  // macOS has no MSG_NOSIGNAL
    #endif
#endif

// netInit(): prepare the network library. Windows REQUIRES WSAStartup before any socket call.
inline bool netInit()
{
#ifdef _WIN32
    WSADATA wsa;                                  // Windows fills this with library info
    return WSAStartup(MAKEWORD(2, 2), &wsa) == 0; // ask for Winsock 2.2; 0 means success
#else
    return true;                                  // Linux needs no initialisation
#endif
}

// netCleanup(): release the network library when the program ends.
inline void netCleanup()
{
#ifdef _WIN32
    WSACleanup();   // matching call for WSAStartup
#endif
}

// setNonBlocking(): switch a socket to non-blocking mode. connect() then returns
// immediately and we wait ourselves with select() and OUR OWN timeout.
inline bool setNonBlocking(socket_t s, bool nonBlocking)
{
#ifdef _WIN32
    u_long mode = nonBlocking ? 1 : 0;            // 1 = non-blocking, 0 = blocking
    return ioctlsocket(s, FIONBIO, &mode) == 0;   // FIONBIO = "set non-blocking I/O"
#else
    int flags = fcntl(s, F_GETFL, 0);             // read the current socket flags
    if (flags == -1) return false;
    if (nonBlocking) flags |= O_NONBLOCK;         // turn the non-blocking bit ON
    else             flags &= ~O_NONBLOCK;        // turn it OFF
    return fcntl(s, F_SETFL, flags) == 0;         // write the flags back
#endif
}

// enableColors(): true if we may print ANSI colour codes.
//   - the output must be a real terminal (not redirected to a file or pipe)
//   - on Windows 10+ the console must be switched to "virtual terminal" mode first
inline bool enableColors()
{
#ifdef _WIN32
    HANDLE out = GetStdHandle(STD_OUTPUT_HANDLE);           // handle of the console window
    if (out == INVALID_HANDLE_VALUE) return false;
    DWORD mode = 0;
    if (!GetConsoleMode(out, &mode)) return false;          // fails when output is redirected
    return SetConsoleMode(out, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING) != 0; // turn colour codes on
#else
    return isatty(STDOUT_FILENO) != 0;                      // true only for a terminal
#endif
}
