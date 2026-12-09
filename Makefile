CXX      = g++
CXXFLAGS = -std=c++17 -Wall -Wextra -O2 -pthread
SRC      = main.cpp args.cpp input.cpp output.cpp scanner.cpp services.cpp

netscan: $(SRC) platform.h config.h args.h input.h output.h scanner.h services.h
	$(CXX) $(CXXFLAGS) $(SRC) -o netscan

clean:
	rm -f netscan
