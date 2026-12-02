/*
 * Copyright (c) Meta Platforms, Inc. and affiliates.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

// wifi_mgr.h over a W5500 SPI Ethernet uplink (CONFIG_HOMEHUB_UPLINK_ETHERNET_W5500),
// built in place of wifi_mgr.c. Everything that reaches the network goes
// through wifi_mgr.h, so the rest of the firmware runs unchanged:
//
// - "Connected" is having a DHCP address on the Ethernet netif, and
//   wifi_mgr_get_netif() is that netif (the tunnel's NAPT, its relay and
//   device.discover use the LAN behind it).
// - A "scan" finds one open network, CONFIG_HOMEHUB_ETH_NETWORK_LABEL, while
//   the cable has a link. Setup's network list shows it; the app sends it
//   back in provision_v2 with no password, it's saved as the device's network
//   (wifi_known), and boot and the keeper rejoin it as any saved network.
// - wifi_mgr_connect() joins nothing: it waits for the address, whatever
//   network it is asked for. The cable is up or it isn't, so disconnecting
//   does nothing either.
//
// The Wi-Fi radio is started but never connects: security draws need a radio
// running to be truly random (components/secure_random/README.md), and
// Bluetooth is off once the device is set up.

#include "wifi_mgr.h"
#include "wifi_known.h"
#include "network_proxy_tls.h"
#include "link_events.h"
#include "identity.h"

#include <string.h>
#include <stdatomic.h>

#include "sdkconfig.h"
#include "esp_err.h"
#include "esp_event.h"
#include "esp_log.h"
#include "esp_mac.h"
#include "esp_netif.h"
#include "esp_timer.h"
#include "esp_wifi.h"
#include "esp_eth.h"
#include "esp_eth_mac_w5500.h"
#include "esp_eth_phy_w5500.h"
#include "driver/gpio.h"
#include "driver/spi_master.h"
#include "freertos/FreeRTOS.h"
#include "freertos/event_groups.h"
#include "freertos/task.h"

static const char *TAG = "link.eth";

#define BIT_LINK   BIT0
#define BIT_GOT_IP BIT1

// How long a scan waits for the link: a W5500 takes a few seconds to
// negotiate after a reset or a cable going in, and boot scans right away.
#define SCAN_LINK_WAIT_MS 5000
// The signal a scan reports for the cable, so it sorts first.
#define ETH_RSSI (-40)

static EventGroupHandle_t s_events;
static esp_netif_t *s_netif;
static esp_eth_handle_t s_eth;
static bool s_inited;
static bool s_has_ip;
static int64_t s_ip_lost_us;
static atomic_bool s_joining;

static bool is_label(const char *ssid) {
    return ssid && strcmp(ssid, CONFIG_HOMEHUB_ETH_NETWORK_LABEL) == 0;
}

static void note_ip_lost(const char *why) {
    xEventGroupClearBits(s_events, BIT_GOT_IP);
    if (!s_has_ip) return;
    s_has_ip = false;
    s_ip_lost_us = esp_timer_get_time();
    link_events_record(LINK_EVENT_WIFI_DOWN, "ethernet %s", why);
}

static void event_handler(void *arg, esp_event_base_t base, int32_t id, void *data) {
    (void)arg;
    if (base == ETH_EVENT && id == ETHERNET_EVENT_CONNECTED) {
        ESP_LOGI(TAG, "link up");
        xEventGroupSetBits(s_events, BIT_LINK);
    } else if (base == ETH_EVENT && id == ETHERNET_EVENT_DISCONNECTED) {
        // The address stays on the netif until DHCP gives up on it, but
        // nothing gets through without a cable: report it gone now, and
        // DHCP's next address (at link up) brings it back.
        ESP_LOGW(TAG, "link down");
        xEventGroupClearBits(s_events, BIT_LINK);
        note_ip_lost("link down");
    } else if (base == IP_EVENT && id == IP_EVENT_ETH_GOT_IP) {
        const ip_event_got_ip_t *ev = (const ip_event_got_ip_t *)data;
        ESP_LOGI(TAG, "got IP " IPSTR, IP2STR(&ev->ip_info.ip));
        if (!s_has_ip) {
            s_has_ip = true;
            if (s_ip_lost_us) {
                link_events_record(LINK_EVENT_WIFI_UP, "ethernet got IP after %llus without it",
                                   (unsigned long long)((esp_timer_get_time() - s_ip_lost_us) / 1000000));
            } else {
                link_events_record(LINK_EVENT_WIFI_UP, "ethernet got IP");
            }
        }
        xEventGroupSetBits(s_events, BIT_GOT_IP);
    } else if (base == IP_EVENT && id == IP_EVENT_ETH_LOST_IP) {
        ESP_LOGW(TAG, "lost IP");
        note_ip_lost("lost IP");
    }
}

// The Wi-Fi radio, started and left idle, for the RNG (see the top).
static void start_idle_radio(void) {
    wifi_init_config_t cfg = WIFI_INIT_CONFIG_DEFAULT();
    ESP_ERROR_CHECK(esp_wifi_init(&cfg));
    ESP_ERROR_CHECK(esp_wifi_set_storage(WIFI_STORAGE_RAM));
    ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_STA));
    ESP_ERROR_CHECK(esp_wifi_start());
}

static esp_err_t start_w5500(void) {
    // Another driver (the button) may have installed it first.
    esp_err_t err = gpio_install_isr_service(0);
    if (err != ESP_OK && err != ESP_ERR_INVALID_STATE) return err;

    spi_host_device_t host = (spi_host_device_t)CONFIG_HOMEHUB_ETH_SPI_HOST;
    spi_bus_config_t bus = {
        .miso_io_num = CONFIG_HOMEHUB_ETH_SPI_MISO_GPIO,
        .mosi_io_num = CONFIG_HOMEHUB_ETH_SPI_MOSI_GPIO,
        .sclk_io_num = CONFIG_HOMEHUB_ETH_SPI_SCLK_GPIO,
        .quadwp_io_num = -1,
        .quadhd_io_num = -1,
    };
    err = spi_bus_initialize(host, &bus, SPI_DMA_CH_AUTO);
    if (err != ESP_OK) return err;

    spi_device_interface_config_t dev = {
        .mode = 0,
        .clock_speed_hz = CONFIG_HOMEHUB_ETH_SPI_CLOCK_MHZ * 1000 * 1000,
        .queue_size = 20,
        .spics_io_num = CONFIG_HOMEHUB_ETH_SPI_CS_GPIO,
    };
    eth_w5500_config_t w5500 = ETH_W5500_DEFAULT_CONFIG(host, &dev);
    w5500.base.int_gpio_num = CONFIG_HOMEHUB_ETH_INT_GPIO;
    if (w5500.base.int_gpio_num < 0) w5500.base.poll_period_ms = CONFIG_HOMEHUB_ETH_POLL_MS;

    eth_mac_config_t mac_cfg = ETH_MAC_DEFAULT_CONFIG();
    eth_phy_config_t phy_cfg = ETH_PHY_DEFAULT_CONFIG();
    phy_cfg.reset_gpio_num = CONFIG_HOMEHUB_ETH_RST_GPIO;
    esp_eth_mac_t *mac = esp_eth_mac_new_w5500(&w5500, &mac_cfg);
    esp_eth_phy_t *phy = esp_eth_phy_new_w5500(&phy_cfg);
    if (!mac || !phy) return ESP_FAIL;

    esp_eth_config_t eth_cfg = ETH_DEFAULT_CONFIG(mac, phy);
    err = esp_eth_driver_install(&eth_cfg, &s_eth);
    if (err != ESP_OK) return err;

    // The W5500 has no address of its own: use the chip's Ethernet MAC.
    uint8_t addr[6] = {0};
    err = esp_read_mac(addr, ESP_MAC_ETH);
    if (err == ESP_OK) err = esp_eth_ioctl(s_eth, ETH_CMD_S_MAC_ADDR, addr);
    if (err != ESP_OK) return err;
    ESP_LOGI(TAG, "W5500 MAC %02X:%02X:%02X:%02X:%02X:%02X",
             addr[0], addr[1], addr[2], addr[3], addr[4], addr[5]);

    esp_netif_config_t netif_cfg = ESP_NETIF_DEFAULT_ETH();
    s_netif = esp_netif_new(&netif_cfg);
    if (!s_netif) return ESP_FAIL;
    // Named as it advertises, so it's easy to find on the router.
    const char *name = identity_ble_name();
    if (name && name[0]) esp_netif_set_hostname(s_netif, name);
    err = esp_netif_attach(s_netif, esp_eth_new_netif_glue(s_eth));
    if (err != ESP_OK) return err;
    return esp_eth_start(s_eth);
}

void wifi_mgr_init(void) {
    if (s_inited) return;
    s_events = xEventGroupCreate();
    ESP_ERROR_CHECK(esp_netif_init());
    ESP_ERROR_CHECK(esp_event_loop_create_default());
    ESP_ERROR_CHECK(esp_event_handler_instance_register(
        ETH_EVENT, ESP_EVENT_ANY_ID, &event_handler, NULL, NULL));
    ESP_ERROR_CHECK(esp_event_handler_instance_register(
        IP_EVENT, IP_EVENT_ETH_GOT_IP, &event_handler, NULL, NULL));
    ESP_ERROR_CHECK(esp_event_handler_instance_register(
        IP_EVENT, IP_EVENT_ETH_LOST_IP, &event_handler, NULL, NULL));
    start_idle_radio();
    // Not fatal: without Ethernet the device still sets up over Bluetooth,
    // and reports the network as down.
    esp_err_t err = start_w5500();
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "W5500 start failed: %s", esp_err_to_name(err));
    } else {
        ESP_LOGI(TAG, "W5500 started (SPI%d, %d MHz)",
                 CONFIG_HOMEHUB_ETH_SPI_HOST + 1, CONFIG_HOMEHUB_ETH_SPI_CLOCK_MHZ);
    }
    s_inited = true;
}

esp_netif_t *wifi_mgr_get_netif(void) {
    return s_netif;
}

bool wifi_mgr_connect(const char *ssid, const char *password, int timeout_ms) {
    (void)password;
    if (!s_inited) wifi_mgr_init();
    if (!is_label(ssid)) {
        ESP_LOGI(TAG, "joining %s means the Ethernet uplink", ssid ? ssid : "(none)");
    }
    // The proxy saved for the network applies, as on Wi-Fi.
    network_proxy_config_t proxy;
    wifi_known_get_proxy(CONFIG_HOMEHUB_ETH_NETWORK_LABEL, &proxy);
    network_proxy_set_active(&proxy);
    network_proxy_wipe(&proxy, sizeof(proxy));

    atomic_store(&s_joining, true);
    EventBits_t bits = xEventGroupWaitBits(s_events, BIT_GOT_IP, pdFALSE, pdFALSE,
                                           pdMS_TO_TICKS(timeout_ms > 0 ? timeout_ms : 0));
    atomic_store(&s_joining, false);
    bool connected = (bits & BIT_GOT_IP) != 0;
    if (!connected) ESP_LOGW(TAG, "no Ethernet address within %d ms", timeout_ms);
    return connected;
}

bool wifi_mgr_seed_channel_hint(const char *ssid, uint8_t channel) {
    (void)ssid;
    (void)channel;
    return false;
}

bool wifi_mgr_get_connected_channel(uint8_t *channel) {
    (void)channel;
    return false;
}

// A rejoin goes straight to wifi_mgr_connect(), which waits for the address.
bool wifi_mgr_has_cached_ap(const char *ssid, int min_rssi) {
    (void)min_rssi;
    return is_label(ssid);
}

void wifi_mgr_disconnect(void) {
}

bool wifi_mgr_is_connected(void) {
    if (!s_inited) return false;
    return (xEventGroupGetBits(s_events) & BIT_GOT_IP) != 0;
}

bool wifi_mgr_joining(char *ssid, size_t cap) {
    bool joining = atomic_load(&s_joining);
    if (joining && ssid && cap) strlcpy(ssid, CONFIG_HOMEHUB_ETH_NETWORK_LABEL, cap);
    return joining;
}

static bool link_up(int wait_ms) {
    if (!s_inited) return false;
    EventBits_t bits = xEventGroupWaitBits(s_events, BIT_LINK, pdFALSE, pdFALSE,
                                           pdMS_TO_TICKS(wait_ms));
    return (bits & BIT_LINK) != 0;
}

static int fill_entry(wifi_scan_entry_t *out, int max_entries) {
    if (!out || max_entries <= 0) return 0;
    memset(&out[0], 0, sizeof(out[0]));
    strlcpy(out[0].ssid, CONFIG_HOMEHUB_ETH_NETWORK_LABEL, sizeof(out[0].ssid));
    out[0].rssi = ETH_RSSI;
    out[0].auth_mode = 0;   // open: the app asks for no password
    return 1;
}

int wifi_mgr_scan(wifi_scan_entry_t *out, int max_entries, uint8_t channel,
                  const char *target_ssid) {
    (void)channel;
    if (!s_inited || !out || max_entries <= 0) return 0;
    if (target_ssid && !is_label(target_ssid)) return 0;
    return link_up(SCAN_LINK_WAIT_MS) ? fill_entry(out, max_entries) : 0;
}

int wifi_mgr_scan_and_cache(void) {
    wifi_scan_entry_t e;
    return wifi_mgr_scan(&e, 1, 0, NULL);
}

int wifi_mgr_scan_and_merge_cache(void) {
    return wifi_mgr_scan_and_cache();
}

int wifi_mgr_get_cached_scan(wifi_scan_entry_t *out, int max_entries) {
    return link_up(0) ? fill_entry(out, max_entries) : 0;
}

bool wifi_mgr_cached_scan_has(const char *ssid) {
    return is_label(ssid) && link_up(0);
}
