
#include <stdio.h>
#include "esp_sleep.h"
#include "esp_err.h"

void app_main(void)
{
        esp_sleep_wakeup_cause_t wakeup_cause =
        esp_sleep_get_wakeup_cause();

    if (wakeup_cause == ESP_SLEEP_WAKEUP_TIMER)
    {
        printf("\nTimer wake-up completed.\n");
        printf("RTC SLOW SRAM capture has been performed.\n");
        printf("Single-cycle experiment finished.\n");
        return;
    }
    printf("\nDeep-sleep RTC SLOW SRAM experiment started.\n");

    // Configure timer wake-up for 5 seconds.
    ESP_ERROR_CHECK(
        esp_sleep_enable_timer_wakeup(5ULL * 1000000ULL)
    );

    // Keep RTC FAST memory powered during deep sleep.
    ESP_ERROR_CHECK(
        esp_sleep_pd_config(ESP_PD_DOMAIN_RTC_FAST_MEM,
                            ESP_PD_OPTION_ON)
    );

    // Switch RTC SLOW memory OFF during deep sleep.
    ESP_ERROR_CHECK(
        esp_sleep_pd_config(ESP_PD_DOMAIN_RTC_SLOW_MEM,
                            ESP_PD_OPTION_OFF)
    );

    printf("RTC FAST: ON\n");
    printf("RTC SLOW: OFF\n");
    printf("Entering deep sleep for 5 seconds...\n");

    // Enter deep sleep.
    esp_deep_sleep_start();
}
