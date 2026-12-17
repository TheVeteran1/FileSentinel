CC = gcc
CFLAGS = -std=c11 -D_DEFAULT_SOURCE -Wall -Wextra -O2

ifeq ($(OS),Windows_NT)
    LDLIBS = -lbcrypt
    TARGET = filesentinel.exe
else
    LDLIBS = -lcrypto
    TARGET = filesentinel
endif

.PHONY: all clean

all: $(TARGET)

$(TARGET): src/filesentinel.c
	$(CC) $(CFLAGS) -o $@ $< $(LDLIBS)

clean:
	rm -f filesentinel filesentinel.exe
