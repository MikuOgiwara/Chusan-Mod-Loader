#include <cstdio>
#include <cstdint>
#include <cstring>

#include "../src/raw_memory_access.h"

int main() {
    int failures = 0;

    // Valid round-trip: write a known byte sequence into a real, valid
    // buffer via WriteMemory, then read it back via ReadMemory and
    // confirm it matches exactly.
    {
        std::uint8_t buffer[8] = {0};
        std::uint8_t const data_to_write[8] = {0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88};

        bool const write_ok = WriteMemory(buffer, data_to_write, sizeof(data_to_write));
        std::uint8_t read_back[8] = {0};
        bool const read_ok = ReadMemory(buffer, read_back, sizeof(read_back));

        if (!write_ok || !read_ok || std::memcmp(read_back, data_to_write, sizeof(data_to_write)) != 0) {
            printf("FAIL: valid round-trip did not work (write_ok=%d, read_ok=%d)\n", write_ok, read_ok);
            failures++;
        } else {
            printf("PASS: valid round-trip through WriteMemory/ReadMemory works\n");
        }
    }

    // Invalid address: reading from nullptr must raise a structured
    // exception that ReadMemory catches, returning false - the test
    // process itself must NOT crash.
    {
        std::uint8_t out_buffer[8] = {0};
        bool const ok = ReadMemory(nullptr, out_buffer, sizeof(out_buffer));
        if (ok) {
            printf("FAIL: ReadMemory(nullptr, ...) unexpectedly succeeded\n");
            failures++;
        } else {
            printf("PASS: ReadMemory correctly caught an invalid address and returned false\n");
        }
    }

    // Invalid address: writing to nullptr must also be caught and
    // returned as false, without crashing.
    {
        std::uint8_t const data_to_write[8] = {0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x00, 0x11};
        bool const ok = WriteMemory(nullptr, data_to_write, sizeof(data_to_write));
        if (ok) {
            printf("FAIL: WriteMemory(nullptr, ...) unexpectedly succeeded\n");
            failures++;
        } else {
            printf("PASS: WriteMemory correctly caught an invalid address and returned false\n");
        }
    }

    // The process must still be alive and functional after both caught
    // crashes above - prove it with another valid round-trip.
    {
        std::uint8_t buffer[4] = {0};
        std::uint8_t const data_to_write[4] = {0x01, 0x02, 0x03, 0x04};

        bool const write_ok = WriteMemory(buffer, data_to_write, sizeof(data_to_write));
        std::uint8_t read_back[4] = {0};
        bool const read_ok = ReadMemory(buffer, read_back, sizeof(read_back));

        if (!write_ok || !read_ok || std::memcmp(read_back, data_to_write, sizeof(data_to_write)) != 0) {
            printf("FAIL: process did not recover after the caught invalid-address accesses\n");
            failures++;
        } else {
            printf("PASS: process recovered and continued normally after the caught invalid accesses\n");
        }
    }

    if (failures > 0) {
        printf("%d test(s) FAILED\n", failures);
        return 1;
    }
    printf("All tests PASSED\n");
    return 0;
}
