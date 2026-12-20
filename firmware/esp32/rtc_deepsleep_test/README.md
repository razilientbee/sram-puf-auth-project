# RTC SLOW SRAM Capture Firmware

## 1. Overview

This ESP-IDF application performs a single-cycle RTC SLOW SRAM capture experiment on an ESP32. A custom deep-sleep wake stub captures a fixed 256-byte memory region and transmits the captured bytes over UART.

This firmware is retained as the baseline acquisition implementation for the SRAM PUF characterization work.

## 2. Hardware and Software Environment

- Development board: ESP32-WROOM-32
- SoC: ESP32-D0WD-V3, revision 3.1
- USB-to-serial bridge: CP2102
- Framework: ESP-IDF v5.5.5
- Target: `esp32`

## 3. Capture Configuration

| Parameter | Configuration |
|---|---|
| Memory region | RTC SLOW SRAM |
| Capture start address | `0x50000054` |
| Capture size | 256 bytes |
| Deep-sleep duration | 5 seconds |
| RTC FAST memory | Powered ON during deep sleep |
| RTC SLOW memory | Powered OFF during deep sleep |
| Output interface | UART 0 |

## 4. Capture Procedure

1. The application configures a timer wake-up for five seconds.
2. RTC FAST memory is kept powered during deep sleep.
3. RTC SLOW memory is configured to power OFF during deep sleep.
4. The ESP32 enters deep sleep.
5. On timer wake-up, the custom wake stub executes before normal application startup.
6. The wake stub reads 256 bytes from the configured RTC SLOW SRAM address.
7. The captured bytes are temporarily stored in RTC FAST memory.
8. The wake stub transmits the capture over UART.
9. After wake-up, the application reports completion and terminates the single-cycle experiment.

## 5. UART Output Format

Each capture is enclosed by the following markers:

- `RTC_SLOW_CAPTURE_START`
- `RTC_SLOW_CAPTURE_END`

Each data line contains a relative byte offset and its corresponding hexadecimal value:

`AAAA: XX`

The offsets range from `0000` to `00FF`. They represent positions within the captured buffer, not absolute SRAM addresses.

## 6. Project Structure

- `main/rtc_deepsleep_test.c`: Deep-sleep configuration and application entry point.
- `main/rtc_wake_stub.c`: Custom wake stub, SRAM capture and UART transmission.
- `main/CMakeLists.txt`: Component source configuration.
- `CMakeLists.txt`: ESP-IDF project configuration.
- `sdkconfig`: Project configuration.

## 7. Experimental Scope and Limitations

- The capture region is fixed at 256 bytes.
- The capture start address is hardcoded in the wake stub.
- The firmware performs one capture cycle per application run.
- No board identification or environmental metadata is embedded in the UART capture.
- The application completion message does not independently validate the transmitted capture contents.
- The captured region does not represent the entire RTC SLOW SRAM.

This firmware is retained as the baseline implementation. Changes to the capture region or acquisition procedure require separate experimental justification and validation.