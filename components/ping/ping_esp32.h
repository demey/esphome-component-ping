/*
 * Copyright (c) 2021 Tomoyuki Sakurai <y@trombik.org>
 *
 * Permission to use, copy, modify, and distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */

#pragma once

#if defined(USE_ESP32)
#include <atomic>
#include <cstring>
#include <mutex>
#include <string>

#include "esp_err.h"
#include "lwip/inet.h"
#include "lwip/ip_addr.h"
#include "lwip/sockets.h"
#include "ping_sock.h"

#include "esphome/components/sensor/sensor.h"
#include "esphome/core/log.h"

#define TAG "ping_esp32"

namespace esphome {
namespace ping {
class PingSensorESP32 : public PingSensor {
 public:
  void setup() override { init_ping(); }

  void update() override {
    float loss;
    int latency_ms;
    {
      std::lock_guard<std::mutex> lock(stats_mutex_);
      loss = this->get_latest_loss();
      latency_ms = this->get_latest_latency();
    }

    if (loss >= 0 && this->packet_loss_sensor_ != nullptr) {
      packet_loss_sensor_->publish_state(loss);
    }
    if (latency_ms >= 0 && this->latency_sensor_ != nullptr) {
      latency_sensor_->publish_state(static_cast<float>(latency_ms) / 1000.0f);
    }

    if (!target_valid_) {
      ESP_LOGE(TAG, "invalid target address: `%s`", target.c_str());
      return;
    }

    if (session_running_.load(std::memory_order_acquire)) {
      ESP_LOGW(TAG, "Previous ping session still running, skipping");
      return;
    }

    if (ping_handle_ != nullptr) {
      esp_ping_stop(ping_handle_);
      esp_ping_delete_session(ping_handle_);
      ping_handle_ = nullptr;
    }

    ping_config.timeout_ms = static_cast<uint32_t>(this->timeout > 0 ? this->timeout : 1000);
    ping_config.count = static_cast<uint32_t>(this->n_packet > 0 ? this->n_packet : 1);
    if (ping_config.interval_ms == 0) {
      ping_config.interval_ms = 1000;
    }
    ping_config.task_stack_size = 4096;

    {
      std::lock_guard<std::mutex> lock(stats_mutex_);
      total_success_time_ = 0;
    }

    esp_err_t err = esp_ping_new_session(&ping_config, &cbs, &ping_handle_);
    if (err != ESP_OK) {
      ESP_LOGE(TAG, "esp_ping_new_session: %s", esp_err_to_name(err));
      ping_handle_ = nullptr;
      return;
    }

    session_running_.store(true, std::memory_order_release);
    err = esp_ping_start(ping_handle_);
    if (err != ESP_OK) {
      ESP_LOGE(TAG, "esp_ping_start: %s", esp_err_to_name(err));
      session_running_.store(false, std::memory_order_release);
      esp_ping_delete_session(ping_handle_);
      ping_handle_ = nullptr;
    }
  }

 private:
  static void cb_ping_on_ping_success(esp_ping_handle_t hdl, void *context) {
    reinterpret_cast<PingSensorESP32 *>(context)->cmd_ping_on_ping_success(hdl);
  }

  static void cb_cmd_ping_on_ping_end(esp_ping_handle_t hdl, void *context) {
    reinterpret_cast<PingSensorESP32 *>(context)->cmd_ping_on_ping_end(hdl);
  }

  static void cb_cmd_ping_on_ping_timeout(esp_ping_handle_t hdl, void *context) {
    reinterpret_cast<PingSensorESP32 *>(context)->cmd_ping_on_ping_timeout(hdl);
  }

  void cmd_ping_on_ping_success(esp_ping_handle_t hdl) {
    uint8_t ttl = 0;
    uint16_t seqno = 0;
    uint32_t elapsed_time = 0, recv_len = 0;
    ip_addr_t target_addr;
    esp_ping_get_profile(hdl, ESP_PING_PROF_SEQNO, &seqno, sizeof(seqno));
    esp_ping_get_profile(hdl, ESP_PING_PROF_TTL, &ttl, sizeof(ttl));
    esp_ping_get_profile(hdl, ESP_PING_PROF_IPADDR, &target_addr, sizeof(target_addr));
    esp_ping_get_profile(hdl, ESP_PING_PROF_SIZE, &recv_len, sizeof(recv_len));
    esp_ping_get_profile(hdl, ESP_PING_PROF_TIMEGAP, &elapsed_time, sizeof(elapsed_time));
    char addr_str[IPADDR_STRLEN_MAX];
    ipaddr_ntoa_r(&target_addr, addr_str, sizeof(addr_str));
    ESP_LOGV(TAG, "%u bytes from %s icmp_seq=%u ttl=%u time=%u ms", recv_len, addr_str, seqno, ttl, elapsed_time);
    std::lock_guard<std::mutex> lock(stats_mutex_);
    total_success_time_ += static_cast<int>(elapsed_time);
  }

  void cmd_ping_on_ping_end(esp_ping_handle_t hdl) {
    ip_addr_t target_addr;
    uint32_t transmitted = 0;
    uint32_t received = 0;
    uint32_t total_time_ms = 0;

    esp_ping_get_profile(hdl, ESP_PING_PROF_REQUEST, &transmitted, sizeof(transmitted));
    esp_ping_get_profile(hdl, ESP_PING_PROF_REPLY, &received, sizeof(received));
    esp_ping_get_profile(hdl, ESP_PING_PROF_IPADDR, &target_addr, sizeof(target_addr));
    esp_ping_get_profile(hdl, ESP_PING_PROF_DURATION, &total_time_ms, sizeof(total_time_ms));

    float loss = 100.0f;
    int mean = 0;
    {
      std::lock_guard<std::mutex> lock(stats_mutex_);
      if (transmitted > 0) {
        loss = (1.0f - (static_cast<float>(received) / static_cast<float>(transmitted))) * 100.0f;
      }
      if (received > 0) {
        mean = total_success_time_ / static_cast<int>(received);
      }
      total_success_time_ = 0;

      char addr_str[IPADDR_STRLEN_MAX];
      ipaddr_ntoa_r(&target_addr, addr_str, sizeof(addr_str));
      ESP_LOGD(TAG, "--- %s ping statistics ---", addr_str);
      ESP_LOGD(TAG, "%u packets transmitted, %u received, %.0f%% packet loss, total time %ums avg time %dms",
               transmitted, received, loss, total_time_ms, mean);

      this->set_latest_loss(loss);
      this->set_latest_latency(mean);
    }

    session_running_.store(false, std::memory_order_release);
  }

  void cmd_ping_on_ping_timeout(esp_ping_handle_t hdl) {
    uint16_t seqno = 0;
    ip_addr_t target_addr;
    esp_ping_get_profile(hdl, ESP_PING_PROF_SEQNO, &seqno, sizeof(seqno));
    esp_ping_get_profile(hdl, ESP_PING_PROF_IPADDR, &target_addr, sizeof(target_addr));
    char addr_str[IPADDR_STRLEN_MAX];
    ipaddr_ntoa_r(&target_addr, addr_str, sizeof(addr_str));
    ESP_LOGV(TAG, "From %s icmp_seq=%u timeout", addr_str, seqno);
  }

 protected:
  std::string tag = "ping_esp32";
  esp_ping_config_t ping_config = ESP_PING_DEFAULT_CONFIG();
  esp_ping_handle_t ping_handle_{nullptr};
  esp_ping_callbacks_t cbs{};
  std::mutex stats_mutex_;
  std::atomic<bool> session_running_{false};
  bool target_valid_{false};
  int total_success_time_{0};

  void init_ping() {
    ip_addr_t target_addr;
    std::memset(&target_addr, 0, sizeof(target_addr));
    int err = inet_pton(AF_INET, target.c_str(), &target_addr);
    if (err == 0) {
      ESP_LOGE(tag.c_str(), "invalid address: `%s`", target.c_str());
      this->status_set_warning();
      target_valid_ = false;
      return;
    } else if (err < 0) {
      ESP_LOGE(tag.c_str(), "inet_pton(): %s", esp_err_to_name(errno));
      this->status_set_warning();
      target_valid_ = false;
      return;
    }

    target_valid_ = true;
    ping_config.target_addr = target_addr;
    ping_config.count = static_cast<uint32_t>(n_packet > 0 ? n_packet : 1);
    ping_config.timeout_ms = static_cast<uint32_t>(timeout > 0 ? timeout : 1000);
    ping_config.task_stack_size = 4096;

    cbs.on_ping_success = PingSensorESP32::cb_ping_on_ping_success;
    cbs.on_ping_timeout = PingSensorESP32::cb_cmd_ping_on_ping_timeout;
    cbs.on_ping_end = PingSensorESP32::cb_cmd_ping_on_ping_end;
    cbs.cb_args = this;
  }

  void reset() {
    std::lock_guard<std::mutex> lock(stats_mutex_);
    total_success_time_ = 0;
  }

  void incr_total_success_time(int time) {
    std::lock_guard<std::mutex> lock(stats_mutex_);
    total_success_time_ += time;
  }
};

}  // namespace ping
}  // namespace esphome
#endif
