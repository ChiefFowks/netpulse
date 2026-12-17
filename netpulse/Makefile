CXX      ?= g++
CXXFLAGS ?= -std=c++17 -O2 -Wall -Wextra -pthread
LDFLAGS  ?= -pthread

NET  := net/sys.cpp net/packet.cpp net/probes.cpp net/inventory.cpp net/analyze.cpp net/runner.cpp net/report.cpp net/httpd.cpp net/demo.cpp
APP  := app/ui.cpp app/config.cpp app/platform.cpp third_party/qrcodegen.cpp
HDRS := $(wildcard net/*.h app/*.h third_party/*.hpp)

all: build/netpulse build/test_net build/ui_shot

build/netpulse: app/main.cpp $(APP) $(NET) $(HDRS)
	@mkdir -p build && $(CXX) $(CXXFLAGS) app/main.cpp $(APP) $(NET) -o $@ $(LDFLAGS)

build/test_net: tests/test_net.cpp $(APP) $(NET) $(HDRS)
	@mkdir -p build && $(CXX) $(CXXFLAGS) tests/test_net.cpp $(APP) $(NET) -o $@ $(LDFLAGS)

build/ui_shot: tools/ui_shot.cpp $(APP) $(NET) $(HDRS)
	@mkdir -p build && $(CXX) $(CXXFLAGS) tools/ui_shot.cpp $(APP) $(NET) -o $@ $(LDFLAGS)

test: build/test_net
	./build/test_net

# Renders every screen with sample data to build/shots/*.ppm (convert with tools/ppm2png.py)
shots: build/ui_shot
	@mkdir -p build/shots && ./build/ui_shot build/shots

clean:
	rm -rf build
.PHONY: all test shots clean
