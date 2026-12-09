@echo off
REM build.bat - compiles NetScan on Windows with MinGW g++ (needs POSIX threads, see README).
echo Building netscan.exe ...
g++ -std=c++17 -O2 -Wall -Wextra -pthread main.cpp args.cpp input.cpp output.cpp scanner.cpp services.cpp -o netscan.exe -lws2_32
if errorlevel 1 goto fail
echo.
echo Build OK. Try:  netscan.exe --help
goto end
:fail
echo.
echo BUILD FAILED - see README.md, section "Troubleshooting".
:end
