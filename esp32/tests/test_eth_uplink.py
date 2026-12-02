# Copyright (c) Meta Platforms, Inc. and affiliates.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""The W5500 Ethernet uplink (main/eth_uplink.c), behind wifi_mgr.h.

Builds the real eth_uplink.c against fakes of ESP-IDF's Ethernet, netif,
event and FreeRTOS APIs and checks what the rest of the firmware relies on:
one open network in the scan while the cable has a link, a connect that waits
for the DHCP address whatever network it's asked for, "connected" following
the address and the link, and a Wi-Fi radio that's started but never joins.
Also checks the build picks exactly one wifi_mgr.h implementation and that
eth_uplink.c defines every function the header declares.
"""

from __future__ import annotations

import os
import re
import shlex
import subprocess
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
MAIN = ROOT / "main"
ETH_UPLINK_C = MAIN / "eth_uplink.c"
WIFI_MGR_H = MAIN / "wifi_mgr.h"
CMAKE = MAIN / "CMakeLists.txt"
KCONFIG = MAIN / "Kconfig.projbuild"
OVERLAY = ROOT / "devices" / "sdkconfig.waveshare-s3-eth"

FAKES = r"""
#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define CONFIG_HOMEHUB_ETH_NETWORK_LABEL "Ethernet"
#define CONFIG_HOMEHUB_ETH_SPI_HOST 1
#define CONFIG_HOMEHUB_ETH_SPI_CLOCK_MHZ 20
#define CONFIG_HOMEHUB_ETH_SPI_SCLK_GPIO 13
#define CONFIG_HOMEHUB_ETH_SPI_MOSI_GPIO 11
#define CONFIG_HOMEHUB_ETH_SPI_MISO_GPIO 12
#define CONFIG_HOMEHUB_ETH_SPI_CS_GPIO 14
#ifndef CONFIG_HOMEHUB_ETH_INT_GPIO
#define CONFIG_HOMEHUB_ETH_INT_GPIO 10
#endif
#define CONFIG_HOMEHUB_ETH_POLL_MS 10
#define CONFIG_HOMEHUB_ETH_RST_GPIO 9

typedef int esp_err_t;
#define ESP_OK 0
#define ESP_FAIL -1
#define ESP_ERR_INVALID_STATE 0x103
#define ESP_ERROR_CHECK(x) do { if ((x) != ESP_OK) { printf("ESP_ERROR_CHECK %s\n", #x); } } while (0)
static const char *esp_err_to_name(esp_err_t e) { (void)e; return "err"; }
static void log_ignore(const char *tag, const char *fmt, ...) { (void)tag; (void)fmt; }
#define ESP_LOGI(tag, ...) log_ignore(tag, __VA_ARGS__)
#define ESP_LOGW(tag, ...) log_ignore(tag, __VA_ARGS__)
#define ESP_LOGE(tag, ...) log_ignore(tag, __VA_ARGS__)

/* FreeRTOS event groups: no waiting; a wait runs the test's hook first. */
typedef uint32_t EventBits_t;
typedef uint32_t TickType_t;
typedef struct { EventBits_t bits; } fake_group_t;
typedef fake_group_t *EventGroupHandle_t;
#define BIT0 (1u << 0)
#define BIT1 (1u << 1)
#define pdFALSE 0
#define pdMS_TO_TICKS(ms) ((TickType_t)(ms))
static fake_group_t fake_group;
static int fake_waits;
static TickType_t fake_last_wait;
static void (*fake_on_wait)(void);
static EventGroupHandle_t xEventGroupCreate(void) { return &fake_group; }
static EventBits_t xEventGroupSetBits(EventGroupHandle_t g, EventBits_t b) { return g->bits |= b; }
static EventBits_t xEventGroupClearBits(EventGroupHandle_t g, EventBits_t b) { EventBits_t o = g->bits; g->bits &= ~b; return o; }
static EventBits_t xEventGroupGetBits(EventGroupHandle_t g) { return g->bits; }
static EventBits_t xEventGroupWaitBits(EventGroupHandle_t g, EventBits_t want, int clear, int all, TickType_t t) {
    (void)want; (void)clear; (void)all;
    fake_waits++;
    fake_last_wait = t;
    if (fake_on_wait) fake_on_wait();
    return g->bits;
}

static int64_t fake_now_us = 1000000;
static int64_t esp_timer_get_time(void) { return fake_now_us; }

/* Events. */
typedef const char *esp_event_base_t;
typedef void (*esp_event_handler_t)(void *, esp_event_base_t, int32_t, void *);
static const char ETH_EVENT[] = "ETH_EVENT";
static const char IP_EVENT[] = "IP_EVENT";
#define ESP_EVENT_ANY_ID -1
enum { ETHERNET_EVENT_START, ETHERNET_EVENT_STOP, ETHERNET_EVENT_CONNECTED, ETHERNET_EVENT_DISCONNECTED };
enum { IP_EVENT_STA_GOT_IP, IP_EVENT_STA_LOST_IP, IP_EVENT_ETH_GOT_IP = 5, IP_EVENT_ETH_LOST_IP = 6 };
typedef struct { uint32_t addr; } esp_ip4_addr_t;
typedef struct { esp_ip4_addr_t ip; } esp_netif_ip_info_t;
typedef struct { esp_netif_ip_info_t ip_info; } ip_event_got_ip_t;
#define IPSTR "%u"
#define IP2STR(ip) (unsigned)(ip)->addr
static esp_event_handler_t fake_handler;
static int fake_registrations;
static esp_err_t esp_event_loop_create_default(void) { return ESP_OK; }
static esp_err_t esp_event_handler_instance_register(esp_event_base_t b, int32_t id, esp_event_handler_t h, void *arg, void *inst) {
    (void)b; (void)id; (void)arg; (void)inst; fake_handler = h; fake_registrations++; return ESP_OK;
}

/* Netif. */
typedef struct esp_netif_obj { int unused; } esp_netif_t;
typedef struct { int kind; } esp_netif_config_t;
#define ESP_NETIF_DEFAULT_ETH() { 1 }
static esp_netif_t fake_netif;
static char fake_hostname[64];
static esp_err_t esp_netif_init(void) { return ESP_OK; }
static esp_netif_t *esp_netif_new(const esp_netif_config_t *c) { (void)c; return &fake_netif; }
static esp_err_t esp_netif_set_hostname(esp_netif_t *n, const char *h) { (void)n; snprintf(fake_hostname, sizeof(fake_hostname), "%s", h); return ESP_OK; }
static esp_err_t esp_netif_attach(esp_netif_t *n, void *glue) { (void)n; (void)glue; return ESP_OK; }

/* The Wi-Fi radio: only these exist, so joining Wi-Fi doesn't build. */
typedef struct { int unused; } wifi_init_config_t;
#define WIFI_INIT_CONFIG_DEFAULT() { 0 }
typedef enum { WIFI_STORAGE_RAM = 1 } wifi_storage_t;
typedef enum { WIFI_MODE_STA = 1 } wifi_mode_t;
static int fake_wifi_inits, fake_wifi_starts;
static wifi_mode_t fake_wifi_mode;
static esp_err_t esp_wifi_init(const wifi_init_config_t *c) { (void)c; fake_wifi_inits++; return ESP_OK; }
static esp_err_t esp_wifi_set_storage(wifi_storage_t s) { (void)s; return ESP_OK; }
static esp_err_t esp_wifi_set_mode(wifi_mode_t m) { fake_wifi_mode = m; return ESP_OK; }
static esp_err_t esp_wifi_start(void) { fake_wifi_starts++; return ESP_OK; }

/* GPIO and SPI. */
typedef int spi_host_device_t;
#define SPI_DMA_CH_AUTO 3
typedef struct { int miso_io_num, mosi_io_num, sclk_io_num, quadwp_io_num, quadhd_io_num; } spi_bus_config_t;
typedef struct { int mode; int clock_speed_hz; int queue_size; int spics_io_num; } spi_device_interface_config_t;
static spi_bus_config_t fake_bus;
static spi_host_device_t fake_host = -1;
static esp_err_t gpio_install_isr_service(int flags) { (void)flags; return ESP_ERR_INVALID_STATE; }
static esp_err_t spi_bus_initialize(spi_host_device_t h, const spi_bus_config_t *b, int dma) {
    (void)dma; fake_host = h; fake_bus = *b; return ESP_OK;
}

/* The W5500 and esp_eth. */
typedef struct { int int_gpio_num; uint32_t poll_period_ms; int spi_host_id; spi_device_interface_config_t *spi_devcfg; } eth_wiznet_config_t;
typedef struct { eth_wiznet_config_t base; } eth_w5500_config_t;
#define ETH_W5500_DEFAULT_CONFIG(h, d) { .base = { .int_gpio_num = 4, .poll_period_ms = 0, .spi_host_id = (h), .spi_devcfg = (d) } }
typedef struct { int unused; } eth_mac_config_t;
typedef struct { int reset_gpio_num; } eth_phy_config_t;
#define ETH_MAC_DEFAULT_CONFIG() { 0 }
#define ETH_PHY_DEFAULT_CONFIG() { 5 }
typedef struct { int unused; } esp_eth_mac_t;
typedef struct { int unused; } esp_eth_phy_t;
typedef struct { esp_eth_mac_t *mac; esp_eth_phy_t *phy; } esp_eth_config_t;
#define ETH_DEFAULT_CONFIG(m, p) { .mac = (m), .phy = (p) }
typedef void *esp_eth_handle_t;
#define ETH_CMD_S_MAC_ADDR 2
#define ESP_MAC_ETH 3
static esp_eth_mac_t fake_mac;
static esp_eth_phy_t fake_phy;
static eth_w5500_config_t fake_w5500;
static spi_device_interface_config_t fake_dev;
static int fake_phy_reset = -2;
static uint8_t fake_mac_set[6];
static int fake_eth_starts;
static esp_eth_mac_t *esp_eth_mac_new_w5500(const eth_w5500_config_t *c, const eth_mac_config_t *m) {
    (void)m; fake_w5500 = *c; fake_dev = *c->base.spi_devcfg; return &fake_mac;
}
static esp_eth_phy_t *esp_eth_phy_new_w5500(const eth_phy_config_t *c) { fake_phy_reset = c->reset_gpio_num; return &fake_phy; }
static esp_err_t esp_eth_driver_install(const esp_eth_config_t *c, esp_eth_handle_t *h) { (void)c; *h = &fake_mac; return ESP_OK; }
static esp_err_t esp_read_mac(uint8_t *mac, int type) { (void)type; for (int i = 0; i < 6; i++) mac[i] = (uint8_t)(0xA0 + i); return ESP_OK; }
static esp_err_t esp_eth_ioctl(esp_eth_handle_t h, int cmd, void *arg) { (void)h; if (cmd == ETH_CMD_S_MAC_ADDR) memcpy(fake_mac_set, arg, 6); return ESP_OK; }
static void *esp_eth_new_netif_glue(esp_eth_handle_t h) { return h; }
static esp_err_t esp_eth_start(esp_eth_handle_t h) { (void)h; fake_eth_starts++; return ESP_OK; }

/* The firmware's own. */
typedef struct { int type; } network_proxy_config_t;
static char fake_proxy_for[40];
static int fake_proxy_sets;
static bool wifi_known_get_proxy(const char *ssid, network_proxy_config_t *out) {
    snprintf(fake_proxy_for, sizeof(fake_proxy_for), "%s", ssid); out->type = 0; return true;
}
static void network_proxy_set_active(const network_proxy_config_t *p) { (void)p; fake_proxy_sets++; }
static void network_proxy_wipe(void *p, size_t n) { memset(p, 0, n); }
enum { LINK_EVENT_WIFI_DOWN, LINK_EVENT_WIFI_UP };
static int fake_ups, fake_downs;
static void link_events_record(int ev, const char *fmt, ...) { (void)fmt; if (ev == LINK_EVENT_WIFI_UP) fake_ups++; else fake_downs++; }
static const char *identity_ble_name(void) { return "MuseGadget-E6C218"; }
"""

# The headers eth_uplink.c includes, besides wifi_mgr.h: empty here, since
# FAKES (force-included first) has everything they would declare.
STUB_HEADERS = [
    "wifi_known.h", "network_proxy_tls.h", "link_events.h", "identity.h",
    "sdkconfig.h", "esp_err.h", "esp_event.h", "esp_log.h", "esp_mac.h",
    "esp_netif.h", "esp_timer.h", "esp_wifi.h", "esp_eth.h",
    "esp_eth_mac_w5500.h", "esp_eth_phy_w5500.h", "driver/gpio.h",
    "driver/spi_master.h", "freertos/FreeRTOS.h", "freertos/event_groups.h",
    "freertos/task.h",
]

HARNESS = r"""
#include "eth_uplink.c"

#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); return 1; } } while (0)

static void fire(esp_event_base_t base, int32_t id) {
    ip_event_got_ip_t ev = { .ip_info = { .ip = { 42 } } };
    fake_handler(NULL, base, id, &ev);
}
static void link_up_now(void) { fire(ETH_EVENT, ETHERNET_EVENT_CONNECTED); }
static void dhcp_now(void) { fire(IP_EVENT, IP_EVENT_ETH_GOT_IP); }
static bool seen_joining;
static void check_joining(void) {
    char name[33] = {0};
    seen_joining = wifi_mgr_joining(name, sizeof(name)) && strcmp(name, "Ethernet") == 0;
}

int main(void) {
    wifi_scan_entry_t scan[4];

    // Before init nothing is up, and nothing touches the hardware.
    CHECK(!wifi_mgr_is_connected());
    CHECK(wifi_mgr_get_netif() == NULL);
    CHECK(wifi_mgr_scan(scan, 4, 0, NULL) == 0);

    wifi_mgr_init();
    wifi_mgr_init();   // idempotent
    CHECK(fake_registrations == 3);
    CHECK(wifi_mgr_get_netif() == &fake_netif);
    // The W5500 on the configured bus and pins.
    CHECK(fake_host == 1);
    CHECK(fake_bus.sclk_io_num == 13 && fake_bus.mosi_io_num == 11 && fake_bus.miso_io_num == 12);
    CHECK(fake_dev.spics_io_num == 14 && fake_dev.clock_speed_hz == 20000000);
#if CONFIG_HOMEHUB_ETH_INT_GPIO >= 0
    CHECK(fake_w5500.base.int_gpio_num == 10 && fake_w5500.base.poll_period_ms == 0);
#else
    CHECK(fake_w5500.base.int_gpio_num == -1 && fake_w5500.base.poll_period_ms == 10);
#endif
    CHECK(fake_phy_reset == 9);
    CHECK(fake_mac_set[0] == 0xA0 && fake_mac_set[5] == 0xA5);
    CHECK(strcmp(fake_hostname, "MuseGadget-E6C218") == 0);
    CHECK(fake_eth_starts == 1);
    // The radio runs for the RNG, in station mode, and joins nothing (no
    // esp_wifi_connect() exists to call).
    CHECK(fake_wifi_inits == 1 && fake_wifi_starts == 1 && fake_wifi_mode == WIFI_MODE_STA);

    // No cable: the scan waits for a link, then finds nothing.
    fake_waits = 0;
    CHECK(wifi_mgr_scan(scan, 4, 0, NULL) == 0);
    CHECK(fake_waits == 1 && fake_last_wait == 5000);
    CHECK(wifi_mgr_get_cached_scan(scan, 4) == 0);
    CHECK(!wifi_mgr_cached_scan_has("Ethernet"));
    // Nor does a connect, which times out.
    CHECK(!wifi_mgr_connect("Ethernet", "", 1500));
    CHECK(fake_last_wait == 1500);
    CHECK(!wifi_mgr_joining(NULL, 0));

    // The cable goes in during the scan: one open network, the label.
    fake_on_wait = link_up_now;
    memset(scan, 0x7f, sizeof(scan));
    CHECK(wifi_mgr_scan(scan, 4, 0, NULL) == 1);
    fake_on_wait = NULL;
    CHECK(strcmp(scan[0].ssid, "Ethernet") == 0);
    CHECK(scan[0].auth_mode == 0);
    CHECK(scan[0].rssi == -40);
    CHECK(wifi_mgr_scan_and_cache() == 1);
    CHECK(wifi_mgr_scan_and_merge_cache() == 1);
    CHECK(wifi_mgr_get_cached_scan(scan, 4) == 1);
    CHECK(wifi_mgr_get_cached_scan(scan, 0) == 0);
    CHECK(wifi_mgr_cached_scan_has("Ethernet"));
    CHECK(!wifi_mgr_cached_scan_has("HomeWiFi"));
    // A probe for another network finds nothing; for the label, the label.
    CHECK(wifi_mgr_scan(scan, 4, 6, "HomeWiFi") == 0);
    CHECK(wifi_mgr_scan(scan, 4, 0, "Ethernet") == 1);
    // A link isn't an address.
    CHECK(!wifi_mgr_is_connected());

    // Connecting waits for DHCP, whatever network and password it's given,
    // and applies the proxy saved for the label.
    fake_on_wait = dhcp_now;
    CHECK(wifi_mgr_connect("HomeWiFi", "secret", 20000));
    fake_on_wait = NULL;
    CHECK(fake_last_wait == 20000);
    CHECK(strcmp(fake_proxy_for, "Ethernet") == 0 && fake_proxy_sets == 2);
    CHECK(wifi_mgr_is_connected());
    CHECK(fake_ups == 1);
    // Already up: a connect returns at once.
    CHECK(wifi_mgr_connect("Ethernet", "", 20000));
    // A rejoin goes straight to connect for the label only; no Wi-Fi channels.
    CHECK(wifi_mgr_has_cached_ap("Ethernet", -70));
    CHECK(!wifi_mgr_has_cached_ap("HomeWiFi", -70));
    CHECK(!wifi_mgr_has_cached_ap(NULL, -70));
    uint8_t ch = 0;
    CHECK(!wifi_mgr_get_connected_channel(&ch));
    CHECK(!wifi_mgr_seed_channel_hint("Ethernet", 6));

    // Disconnecting can't unplug the cable.
    wifi_mgr_disconnect();
    CHECK(wifi_mgr_is_connected());

    // The cable comes out: down at once, recorded once, and no network.
    int downs = fake_downs;
    fire(ETH_EVENT, ETHERNET_EVENT_DISCONNECTED);
    CHECK(!wifi_mgr_is_connected());
    CHECK(fake_downs == downs + 1);
    CHECK(wifi_mgr_get_cached_scan(scan, 4) == 0);
    // DHCP giving up afterwards isn't a second outage.
    fire(IP_EVENT, IP_EVENT_ETH_LOST_IP);
    CHECK(fake_downs == downs + 1);

    // Back in: link, then a fresh address.
    link_up_now();
    CHECK(!wifi_mgr_is_connected());
    dhcp_now();
    CHECK(wifi_mgr_is_connected());
    CHECK(fake_ups == 2);
    // A renewal is no new outage's end.
    dhcp_now();
    CHECK(fake_ups == 2);

    // Losing the lease with the cable in.
    fire(IP_EVENT, IP_EVENT_ETH_LOST_IP);
    CHECK(!wifi_mgr_is_connected());
    CHECK(fake_downs == downs + 2);

    // The label shows while a connect waits, and only then.
    fake_on_wait = check_joining;
    CHECK(!wifi_mgr_connect("Ethernet", "", 100));
    fake_on_wait = NULL;
    CHECK(seen_joining);
    char name[33] = {0};
    CHECK(!wifi_mgr_joining(name, sizeof(name)));
    printf("ok\n");
    return 0;
}
"""


def _defined_functions(source: str) -> set[str]:
    return set(re.findall(r"^[A-Za-z_][\w \*]*?\b(wifi_mgr_\w+)\([^;{]*\)\s*\{",
                          source, re.MULTILINE))


def _declared_functions(header: str) -> set[str]:
    code = re.sub(r"//[^\n]*|/\*.*?\*/", "", header, flags=re.DOTALL)
    return set(re.findall(r"\b(wifi_mgr_\w+)\([^;{]*\);", code))


class EthUplinkTest(unittest.TestCase):
    def _run(self, int_gpio: int) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            stubs = Path(tmp) / "stubs"
            for name in STUB_HEADERS:
                path = stubs / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text("#pragma once\n")
            fakes = Path(tmp) / "fakes.h"
            fakes.write_text(f"#define CONFIG_HOMEHUB_ETH_INT_GPIO {int_gpio}\n" + FAKES)
            # Beside the stubs, so its quoted includes find them and not
            # main/'s headers; wifi_mgr.h is the real one.
            for real in (ETH_UPLINK_C, WIFI_MGR_H):
                (stubs / real.name).write_text(real.read_text())
            src = stubs / "eth_uplink_test.c"
            src.write_text(HARNESS)
            binary = Path(tmp) / "eth_uplink_test"
            built = subprocess.run(
                [*shlex.split(os.environ.get("CC", "cc")), "-std=c11", "-O1",
                 "-Wall", "-Wextra", "-Werror", "-Wno-unused-function",
                 "-Wno-unused-parameter",
                 "-fsanitize=address,undefined", "-fno-omit-frame-pointer",
                 "-include", str(fakes),
                 "-include", str(ROOT / "tests" / "host_compat.h"),
                 "-I", str(stubs),
                 str(src), "-o", str(binary)],
                capture_output=True, text=True)
            self.assertEqual(built.returncode, 0, built.stdout + built.stderr)
            ran = subprocess.run([str(binary)], capture_output=True, text=True)
            self.assertEqual(ran.returncode, 0, ran.stdout + ran.stderr)
            self.assertIn("ok", ran.stdout)
            self.assertNotIn("ESP_ERROR_CHECK", ran.stdout)

    def test_uplink_with_interrupt_pin(self) -> None:
        self._run(10)

    def test_uplink_polling_without_interrupt_pin(self) -> None:
        self._run(-1)

    def test_defines_all_of_wifi_mgr_h(self) -> None:
        declared = _declared_functions(WIFI_MGR_H.read_text())
        self.assertGreater(len(declared), 10)
        defined = _defined_functions(ETH_UPLINK_C.read_text())
        self.assertEqual(declared - defined, set(), "eth_uplink.c is missing these")
        self.assertEqual(defined - declared, set(), "eth_uplink.c defines these beyond wifi_mgr.h")

    def test_build_picks_one_implementation(self) -> None:
        cmake = CMAKE.read_text()
        self.assertEqual(cmake.count('"wifi_mgr.c"'), 1)
        self.assertEqual(cmake.count('"eth_uplink.c"'), 1)
        self.assertRegex(
            cmake,
            r'if\(CONFIG_HOMEHUB_UPLINK_ETHERNET_W5500\)\s*'
            r'list\(APPEND GADGET_SRCS "eth_uplink\.c"\)\s*else\(\)\s*'
            r'list\(APPEND GADGET_SRCS "wifi_mgr\.c"\)\s*endif\(\)')

    def test_option_stays_out_of_builds_it_does_not_cover(self) -> None:
        kconfig = KCONFIG.read_text()
        block = kconfig[kconfig.index("config HOMEHUB_UPLINK_ETHERNET_W5500"):]
        depends = block.splitlines()[2]
        for symbol in ("!MUSE_ENABLED", "!MUSE_GADGET_BLE_AUDIO",
                       "!MUSE_GADGET_BLE_STANDALONE", "!HOMEHUB_PIPELINE_BENCH"):
            self.assertIn(symbol, depends)

    def test_waveshare_s3_eth_overlay(self) -> None:
        overlay = OVERLAY.read_text()
        for line in ("CONFIG_HOMEHUB_UPLINK_ETHERNET_W5500=y",
                     "CONFIG_HOMEHUB_ETH_SPI_SCLK_GPIO=13",
                     "CONFIG_HOMEHUB_ETH_SPI_MOSI_GPIO=11",
                     "CONFIG_HOMEHUB_ETH_SPI_MISO_GPIO=12",
                     "CONFIG_HOMEHUB_ETH_SPI_CS_GPIO=14",
                     "CONFIG_HOMEHUB_ETH_INT_GPIO=10",
                     "CONFIG_HOMEHUB_ETH_RST_GPIO=9",
                     "CONFIG_SPIRAM=y",
                     'CONFIG_ESPTOOLPY_FLASHSIZE="16MB"'):
            self.assertIn(line + "\n", overlay)


if __name__ == "__main__":
    unittest.main()
