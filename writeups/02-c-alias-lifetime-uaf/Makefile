UNAME_S := $(shell uname -s)
ifeq ($(UNAME_S),Darwin)
ifndef DEVELOPER_DIR
ifeq ($(origin CC),default)
ifneq ($(wildcard /Applications/Xcode.app/Contents/Developer),)
export DEVELOPER_DIR := /Applications/Xcode.app/Contents/Developer
endif
endif
endif
endif

CC ?= cc
CFLAGS := -Wall -Wextra -Werror -fsanitize=address,undefined -g -O1 -std=c11
LDFLAGS := -fsanitize=address,undefined
TARGET := build_test_session

.PHONY: all test clean

all: $(TARGET)

$(TARGET): session_guard.c session_guard.h test_session.c
	$(CC) $(CFLAGS) session_guard.c test_session.c -o $(TARGET) $(LDFLAGS)

test: $(TARGET)
	./$(TARGET)

clean:
	rm -f $(TARGET) *.o
	rm -rf $(TARGET).dSYM
