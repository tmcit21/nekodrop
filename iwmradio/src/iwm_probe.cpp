// SPDX-License-Identifier: GPL-2.0-only
// Standalone bring-up probe for Intel Wireless-AC 9560 (PCI 8086:A370).
// Verifies RX + raw TX injection completions on the target channel (default
// Ch 44, 5 GHz EU AWDL). Start on the target because a live cross-band change
// after the MAC/binding is refused. --test-2g prepends the old Ch 6 beacon
// smoke test.
#include <windows.h>

#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <string>

#include "iwm.h"
#include "plat.h"

namespace {

std::atomic<bool> g_stop{false};

BOOL WINAPI ctrl_handler(DWORD) {
  g_stop.store(true);
  return TRUE;
}

std::string mac_fmt(const uint8_t *m) {
  char buf[24];
  std::snprintf(buf, sizeof(buf), "%02x:%02x:%02x:%02x:%02x:%02x",
                m[0], m[1], m[2], m[3], m[4], m[5]);
  return buf;
}

bool is_awdl_action(const uint8_t *f, size_t len, uint8_t &subtype_out) {
  if (len < 32) return false;
  if ((f[0] & 0xFCu) != 0xD0u) return false;
  const uint8_t *body = f + 24;
  if (body[0] == 0x7Fu && body[1] == 0x00u && body[2] == 0x17u && body[3] == 0xF2u && body[4] == 0x08u) {
    subtype_out = body[6];
    return true;
  }
  return false;
}

} // namespace

int main(int argc, char **argv) {
  SetConsoleCtrlHandler(ctrl_handler, TRUE);

  std::string fw_path;
  std::string country;
  uint16_t device_id = 0xA370; /* 8086:A370 = AC 9560; 8086:24FD = AC 8265 */
  uint8_t channel = 44;
  unsigned width = 80;
  unsigned listen_sec = 8;
  bool tx_test = true;
  bool test_2g = false;

  for (int i = 1; i < argc; i++) {
    std::string a = argv[i];
    if (a == "--fw" && i + 1 < argc) fw_path = argv[++i];
    else if (a == "--device" && i + 1 < argc) {
      std::string v = argv[++i];
      const auto colon = v.find(':');
      if (colon != std::string::npos) v = v.substr(colon + 1);
      device_id = static_cast<uint16_t>(std::strtoul(v.c_str(), nullptr, 16));
    }
    else if (a == "--country" && i + 1 < argc) {
      country = argv[++i];
      for (char &c : country) if (c >= 'a' && c <= 'z') c = static_cast<char>(c - 'a' + 'A');
    }
    else if (a == "--ch" && i + 1 < argc) channel = static_cast<uint8_t>(std::atoi(argv[++i]));
    else if (a == "--width" && i + 1 < argc) width = static_cast<unsigned>(std::atoi(argv[++i]));
    else if (a == "--sec" && i + 1 < argc) listen_sec = static_cast<unsigned>(std::atoi(argv[++i]));
    else if (a == "--tx-test") tx_test = true;
    else if (a == "--no-tx") tx_test = false;
    else if (a == "--test-2g") test_2g = true;
  }

  auto log = [](const std::string &s) {
    std::cout << "[iwm_probe] " << s << std::endl;
  };

  if (fw_path.empty()) {
    fw_path = (device_id == 0x24FD) ? "firmware/iwlwifi-8265-36.ucode"
                                    : "firmware/iwlwifi-9000-pu-b0-jf-b0-46.ucode";
  }
  log(device_id == 0x24FD ? "Intel Wireless-AC 8265 (8086:24FD) Bring-Up Probe v2"
                          : "Intel Wireless-AC 9560 (8086:A370) Bring-Up Probe v2");
  IwmOptions opt;
  opt.fw_path = fw_path;
  opt.device_id = device_id;
  opt.bt_coex = IWM_BT_COEX_BT;

  IwmDevice dev(log, opt);
  std::string err;
  if (!dev.start(err)) {
    log("FAILED in start(): " + err);
    dev.stop();
    return 1;
  }

  if (country.size() == 2 && country != "ZZ" && country != "00") {
    const bool ok = dev.set_country(country);
    log(std::string("set_country(") + country + ") = " + (ok ? "ok" : "FAILED (continuing)"));
  }

  uint8_t mon_mac[6];
  std::memcpy(mon_mac, dev.hw_mac().data(), 6);
  mon_mac[0] = (mon_mac[0] | 0x02u) & ~0x01u;

  auto sniff_window = [&](uint8_t ch, unsigned w_mhz, unsigned secs) {
    uint64_t total_rx = 0, mgmt_rx = 0, data_rx = 0, awdl_rx = 0;
    const auto t0 = std::chrono::steady_clock::now();
    while (!g_stop.load() && dev.healthy()) {
      const int n = dev.poll([&](const IwmRxFrame &f) {
        total_rx++;
        const uint8_t type = (f.len >= 2) ? (f.data[0] & 0x0Cu) : 0xFFu;
        if (type == 0x00) mgmt_rx++;
        else if (type == 0x08) data_rx++;
        uint8_t sub = 0;
        if (is_awdl_action(f.data, f.len, sub)) {
          awdl_rx++;
          if (awdl_rx <= 10) {
            log("  *** APPLE AWDL RX #" + std::to_string(awdl_rx) + " sub=" + std::to_string(sub) +
                " src=" + mac_fmt(f.data + 10) + " ch=" + std::to_string(f.channel) +
                " rssi=" + std::to_string(f.rssi_dbm) + " dBm len=" + std::to_string(f.len));
          }
        } else if (total_rx <= 5 && f.len >= 16) {
          char fc[16];
          std::snprintf(fc, sizeof(fc), "0x%02X%02X", f.data[0], f.data[1]);
          log("  RX #" + std::to_string(total_rx) + " fc=" + fc +
              " ch=" + std::to_string(f.channel) + " rssi=" + std::to_string(f.rssi_dbm) +
              " dBm len=" + std::to_string(f.len) + " sa=" + mac_fmt(f.data + 10));
        }
      });
      if (n < 0) break;
      const auto elapsed = std::chrono::duration_cast<std::chrono::seconds>(
          std::chrono::steady_clock::now() - t0).count();
      if (elapsed >= static_cast<long long>(secs)) break;
      if (n == 0) delay_us(500);
    }
    log("Ch " + std::to_string(ch) + " (" + std::to_string(w_mhz) + " MHz, " + std::to_string(secs) +
        "s): total_rx=" + std::to_string(total_rx) + " mgmt=" + std::to_string(mgmt_rx) +
        " data=" + std::to_string(data_rx) + " AWDL=" + std::to_string(awdl_rx) +
        " closed_rb=" + std::to_string(dev.rx_closed_rb()));
  };

  auto run_tx_test = [&](const std::string &label) {
    if (!tx_test || !dev.healthy()) return;
    const uint32_t before = dev.tx_resp_count();
    uint8_t pkt[40]{};
    pkt[0] = 0xD0; /* Mgmt Action */
    std::memset(pkt + 4, 0xFF, 6);
    std::memcpy(pkt + 10, mon_mac, 6);
    static constexpr uint8_t kAwdlBssid[6] = {0x00, 0x25, 0x00, 0xFF, 0x94, 0x73};
    std::memcpy(pkt + 16, kAwdlBssid, 6);
    pkt[24] = 0x7F; pkt[25] = 0x00; pkt[26] = 0x17; pkt[27] = 0xF2; pkt[28] = 0x08;
    int sent = 0;
    for (int i = 0; i < 3; i++) {
      if (dev.transmit_frame(pkt, sizeof(pkt), false)) sent++;
    }
    const auto t0 = std::chrono::steady_clock::now();
    while ((dev.tx_resp_count() - before) < static_cast<uint32_t>(sent) &&
           std::chrono::duration_cast<std::chrono::milliseconds>(
               std::chrono::steady_clock::now() - t0).count() < 500) {
      dev.poll({});
      delay_us(500);
    }
    const uint32_t done = dev.tx_resp_count() - before;
    log(std::string("TX TEST (") + label + "): submitted=" + std::to_string(sent) +
        " completed=" + std::to_string(done));
    if (done < static_cast<uint32_t>(sent)) dev.dump_tx_debug();
  };

  /* Start on the target channel by default. A live cross-band change after the
   * binding is refused by the firmware, so testing 5 GHz AWDL must start on
   * the 5 GHz channel. --test-2g keeps the old 2.4 GHz beacon smoke test. */
  const uint8_t first_ch = test_2g ? 6 : channel;
  const unsigned first_w = test_2g ? 20 : width;
  if (!dev.start_monitor(first_ch, first_w, mon_mac)) {
    log("FAILED in start_monitor(" + std::to_string(first_ch) + ", " + std::to_string(first_w) + ")");
    dev.stop();
    return 2;
  }

  if (test_2g) {
    sniff_window(6, 20, 3);
    run_tx_test("Ch 6");
    if (dev.healthy()) {
      log("Switching to Ch " + std::to_string(channel) + " @ " + std::to_string(width) + " MHz...");
      if (!dev.set_channel(channel, width)) {
        log("WARN: set_channel(" + std::to_string(channel) + ", " + std::to_string(width) +
            ") failed, trying 20 MHz...");
        dev.set_channel(channel, 20);
      }
    }
  }

  if (dev.healthy()) {
    run_tx_test("Ch " + std::to_string(channel));
    sniff_window(channel, width, listen_sec);
  }

  log("=== DONE: healthy=" + std::string(dev.healthy() ? "YES" : "NO") +
      " tx_completed=" + std::to_string(dev.tx_resp_count()) + " ===");
  dev.stop();
  return dev.healthy() ? 0 : 3;
}
