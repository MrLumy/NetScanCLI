// config.h - the two fixed settings of the scanner. Change them here, in ONE place.

#pragma once

// Worker threads. 64 is a balance: a full scan finishes quickly, but we do not flood the
// target, the VPN link or our own computer with hundreds of threads.
const int SCAN_THREADS = 64;

// How long (ms) we wait for ONE port to answer. 500 ms is enough for a VPN link; ports that
// stay silent get a second chance with a 3x longer timeout (see scanner.cpp).
const int SCAN_TIMEOUT_MS = 500;
