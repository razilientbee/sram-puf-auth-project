
#include "esp_attr.h"
#include "esp_sleep.h"
#include "esp_rom_sys.h"
#include "soc/dport_reg.h"
#include "soc/dport_access.h"
#include "soc/soc.h"
#include "esp_wake_stub.h"
#include <stdint.h>

#define CAPTURE_SIZE 256
#define RTC_SLOW_CAPTURE_START_ADDR 0x50000054U

// Temporary capture buffer in RTC FAST memory.
static volatile uint8_t rtc_slow_capture[CAPTURE_SIZE]
    RTC_FAST_ATTR __attribute__((used));

// All output strings must reside in RTC FAST memory.
static const char capture_start[] RTC_FAST_ATTR =
    "\r\nRTC_SLOW_CAPTURE_START\r\n";

static const char capture_end[] RTC_FAST_ATTR =
    "\r\nRTC_SLOW_CAPTURE_END\r\n";

static const char byte_format[] RTC_FAST_ATTR =
    "%04X: %02X\r\n";

void RTC_IRAM_ATTR esp_wake_deep_sleep(void)
{
    // Clear MMU for CPU 0.
    _DPORT_REG_WRITE(DPORT_PRO_CACHE_CTRL1_REG,
                     _DPORT_REG_READ(DPORT_PRO_CACHE_CTRL1_REG)
                     | DPORT_PRO_CACHE_MMU_IA_CLR);

    _DPORT_REG_WRITE(DPORT_PRO_CACHE_CTRL1_REG,
                     _DPORT_REG_READ(DPORT_PRO_CACHE_CTRL1_REG)
                     & (~DPORT_PRO_CACHE_MMU_IA_CLR));

    // RTC SLOW SRAM experimental capture starting address.
    volatile const uint8_t *rtc_slow_source =
        (volatile const uint8_t *)RTC_SLOW_CAPTURE_START_ADDR;

    // Capture 256 bytes into RTC FAST memory.
    for (uint32_t i = 0; i < CAPTURE_SIZE; i++)
    {
        rtc_slow_capture[i] = rtc_slow_source[i];
    }

    // Transmit captured data over UART.
    esp_rom_printf(capture_start);

    for (uint32_t i = 0; i < CAPTURE_SIZE; i++)
    {
        esp_rom_printf(byte_format,
                       (unsigned int)i,
                       (unsigned int)rtc_slow_capture[i]);
    }

    esp_rom_printf(capture_end);

    // Wait until UART transmission completes.
    esp_wake_stub_uart_tx_wait_idle(0);
}
