#include <ApplicationServices/ApplicationServices.h>
#include <algorithm>
#include <atomic>
#include <chrono>
#include <cmath>
#include <condition_variable>
#include <cstdint>
#include <iostream>
#include <mutex>
#include <optional>
#include <pqrs/karabiner/driverkit/virtual_hid_device_driver.hpp>
#include <pqrs/karabiner/driverkit/virtual_hid_device_service.hpp>
#include <pqrs/osx/autorelease_pool.hpp>
#include <sstream>
#include <string>
#include <thread>
#include <unordered_map>
#include <vector>

namespace vhid_driver = pqrs::karabiner::driverkit::virtual_hid_device_driver;
namespace vhid_service = pqrs::karabiner::driverkit::virtual_hid_device_service;

static CGPoint current_cursor_position() {
  CGEventRef ev = CGEventCreate(nullptr);
  CGPoint pt = ev ? CGEventGetLocation(ev) : CGPointMake(0, 0);
  if (ev) CFRelease(ev);
  return pt;
}

struct KeyStroke {
  uint16_t usage;
  bool shift;
};

static std::optional<KeyStroke> ascii_to_hid_usage(char c) {
  using kb = pqrs::hid::usage::keyboard_or_keypad;
  if (c >= 'a' && c <= 'z') {
    return KeyStroke{static_cast<uint16_t>(type_safe::get(kb::keyboard_a) + (c - 'a')), false};
  }
  if (c >= 'A' && c <= 'Z') {
    return KeyStroke{static_cast<uint16_t>(type_safe::get(kb::keyboard_a) + (c - 'A')), true};
  }
  if (c >= '1' && c <= '9') {
    return KeyStroke{static_cast<uint16_t>(type_safe::get(kb::keyboard_1) + (c - '1')), false};
  }
  switch (c) {
    case '0': return KeyStroke{type_safe::get(kb::keyboard_0), false};
    case ' ': return KeyStroke{type_safe::get(kb::keyboard_spacebar), false};
    case '\n':
    case '\r': return KeyStroke{type_safe::get(kb::keyboard_return_or_enter), false};
    case '\t': return KeyStroke{type_safe::get(kb::keyboard_tab), false};
    case '-': return KeyStroke{type_safe::get(kb::keyboard_hyphen), false};
    case '_': return KeyStroke{type_safe::get(kb::keyboard_hyphen), true};
    case '=': return KeyStroke{type_safe::get(kb::keyboard_equal_sign), false};
    case '+': return KeyStroke{type_safe::get(kb::keyboard_equal_sign), true};
    case '[': return KeyStroke{type_safe::get(kb::keyboard_open_bracket), false};
    case '{': return KeyStroke{type_safe::get(kb::keyboard_open_bracket), true};
    case ']': return KeyStroke{type_safe::get(kb::keyboard_close_bracket), false};
    case '}': return KeyStroke{type_safe::get(kb::keyboard_close_bracket), true};
    case '\\': return KeyStroke{type_safe::get(kb::keyboard_backslash), false};
    case '|': return KeyStroke{type_safe::get(kb::keyboard_backslash), true};
    case ';': return KeyStroke{type_safe::get(kb::keyboard_semicolon), false};
    case ':': return KeyStroke{type_safe::get(kb::keyboard_semicolon), true};
    case '\'': return KeyStroke{type_safe::get(kb::keyboard_quote), false};
    case '"': return KeyStroke{type_safe::get(kb::keyboard_quote), true};
    case '`': return KeyStroke{type_safe::get(kb::keyboard_grave_accent_and_tilde), false};
    case '~': return KeyStroke{type_safe::get(kb::keyboard_grave_accent_and_tilde), true};
    case ',': return KeyStroke{type_safe::get(kb::keyboard_comma), false};
    case '<': return KeyStroke{type_safe::get(kb::keyboard_comma), true};
    case '.': return KeyStroke{type_safe::get(kb::keyboard_period), false};
    case '>': return KeyStroke{type_safe::get(kb::keyboard_period), true};
    case '/': return KeyStroke{type_safe::get(kb::keyboard_slash), false};
    case '?': return KeyStroke{type_safe::get(kb::keyboard_slash), true};
    case '!': return KeyStroke{type_safe::get(kb::keyboard_1), true};
    case '@': return KeyStroke{type_safe::get(kb::keyboard_2), true};
    case '#': return KeyStroke{type_safe::get(kb::keyboard_3), true};
    case '$': return KeyStroke{type_safe::get(kb::keyboard_4), true};
    case '%': return KeyStroke{type_safe::get(kb::keyboard_5), true};
    case '^': return KeyStroke{type_safe::get(kb::keyboard_6), true};
    case '&': return KeyStroke{type_safe::get(kb::keyboard_7), true};
    case '*': return KeyStroke{type_safe::get(kb::keyboard_8), true};
    case '(': return KeyStroke{type_safe::get(kb::keyboard_9), true};
    case ')': return KeyStroke{type_safe::get(kb::keyboard_0), true};
    default: return std::nullopt;
  }
}

static void move_pointer_closed_loop(vhid_service::client& client, double target_x, double target_y) {
  // Pure hardware relative HID moves in closed loop until cursor converges on (target_x, target_y).
  // Never calls CGEventPost or CGWarpMouseCursorPosition so WindowServer sees 100% genuine DriverKit HID input.
  for (int iter = 0; iter < 80; ++iter) {
    CGPoint cur = current_cursor_position();
    double dx = target_x - cur.x;
    double dy = target_y - cur.y;
    if (std::abs(dx) <= 1.5 && std::abs(dy) <= 1.5) {
      break;
    }
    double step_x = std::clamp(dx * 0.6, -120.0, 120.0);
    double step_y = std::clamp(dy * 0.6, -120.0, 120.0);
    if (std::abs(step_x) < 1.0 && std::abs(dx) > 1.0) step_x = (dx > 0) ? 1.0 : -1.0;
    if (std::abs(step_y) < 1.0 && std::abs(dy) > 1.0) step_y = (dy > 0) ? 1.0 : -1.0;

    vhid_driver::hid_report::pointing_input report;
    report.x = static_cast<int8_t>(std::round(step_x));
    report.y = static_cast<int8_t>(std::round(step_y));
    client.async_post_report(report);
    std::this_thread::sleep_for(std::chrono::milliseconds(10));
  }
}

static void send_key_usage(vhid_service::client& client, uint16_t usage, bool shift, bool cmd = false, bool ctrl = false, bool alt = false) {
  vhid_driver::hid_report::keyboard_input down;
  if (shift) down.modifiers.insert(vhid_driver::hid_report::modifier::left_shift);
  if (cmd) down.modifiers.insert(vhid_driver::hid_report::modifier::left_command);
  if (ctrl) down.modifiers.insert(vhid_driver::hid_report::modifier::left_control);
  if (alt) down.modifiers.insert(vhid_driver::hid_report::modifier::left_option);
  down.keys.insert(usage);
  client.async_post_report(down);
  std::this_thread::sleep_for(std::chrono::milliseconds(20));

  vhid_driver::hid_report::keyboard_input up;
  client.async_post_report(up);
  std::this_thread::sleep_for(std::chrono::milliseconds(20));
}

static bool parse_finite_double(const std::string& raw, double& out) {
  try {
    size_t consumed = 0;
    double value = std::stod(raw, &consumed);
    if (consumed != raw.size() || !std::isfinite(value)) {
      return false;
    }
    out = value;
    return true;
  } catch (...) {
    return false;
  }
}

static bool parse_int_strict(const std::string& raw, int& out) {
  try {
    size_t consumed = 0;
    int value = std::stoi(raw, &consumed);
    if (consumed != raw.size()) {
      return false;
    }
    out = value;
    return true;
  } catch (...) {
    return false;
  }
}

int main(int argc, char** argv) {
  if (argc < 2) {
    std::cerr << "Usage: sudo t3nokvm-vhid <move|click|type|key> [options]\n";
    return 1;
  }

  std::string cmd = argv[1];
  double target_x = 0, target_y = 0;
  std::string button = "left";
  int count = 1;
  bool press_enter = false;
  std::string shortcut;

  for (int i = 2; i < argc; ++i) {
    std::string arg = argv[i];
    if (arg == "--x") {
      if (i + 1 >= argc || !parse_finite_double(argv[++i], target_x)) {
        std::cerr << "Invalid --x value (finite number required)\n";
        return 1;
      }
    } else if (arg == "--y") {
      if (i + 1 >= argc || !parse_finite_double(argv[++i], target_y)) {
        std::cerr << "Invalid --y value (finite number required)\n";
        return 1;
      }
    } else if (arg == "--button") {
      if (i + 1 >= argc) {
        std::cerr << "Missing --button value\n";
        return 1;
      }
      button = argv[++i];
      if (button != "left" && button != "right" && button != "middle") {
        std::cerr << "Invalid --button value (expected left, right, or middle)\n";
        return 1;
      }
    } else if (arg == "--count") {
      int parsed = 0;
      if (i + 1 >= argc || !parse_int_strict(argv[++i], parsed) || parsed < 1 || parsed > 10) {
        std::cerr << "Invalid --count value (expected integer 1-10)\n";
        return 1;
      }
      count = parsed;
    } else if (arg == "--enter") {
      press_enter = true;
    } else if (cmd == "key" && shortcut.empty()) {
      shortcut = arg;
    } else {
      std::cerr << "Unknown or unexpected argument: " << arg << "\n";
      return 1;
    }
  }

  pqrs::dispatcher::extra::initialize_shared_dispatcher(
      pqrs::osx::autorelease_pool::execute_with_autorelease_pool);

  std::mutex mtx;
  std::condition_variable cv;
  bool kbd_ready = false;
  bool ptr_ready = false;
  bool failed = false;

  auto client = std::make_unique<vhid_service::client>();
  auto conn = client->connect({
      .connected = [&client] {
        vhid_service::virtual_hid_keyboard_parameters params;
        params.set_country_code(pqrs::hid::country_code::us);
        client->async_virtual_hid_keyboard_initialize(params);
        client->async_virtual_hid_pointing_initialize();
      },
      .connect_failed = [&](auto&&) {
        std::lock_guard<std::mutex> lk(mtx);
        failed = true;
        cv.notify_all();
      },
      .virtual_hid_keyboard_ready = [&](auto&& ready) {
        std::lock_guard<std::mutex> lk(mtx);
        kbd_ready = ready;
        cv.notify_all();
      },
      .virtual_hid_pointing_ready = [&](auto&& ready) {
        std::lock_guard<std::mutex> lk(mtx);
        ptr_ready = ready;
        cv.notify_all();
      },
  });

  client->async_start();

  {
    std::unique_lock<std::mutex> lk(mtx);
    cv.wait_for(lk, std::chrono::seconds(5), [&] {
      return failed || (kbd_ready && ptr_ready);
    });
  }

  if (failed || !(kbd_ready && ptr_ready)) {
    std::cerr << "Failed to connect to Karabiner-VirtualHIDDevice-Daemon (run as root and ensure DriverKit dext is activated).\n";
    return 2;
  }

  if (cmd == "move") {
    move_pointer_closed_loop(*client, target_x, target_y);
  } else if (cmd == "click") {
    move_pointer_closed_loop(*client, target_x, target_y);
    auto btn_flag = vhid_driver::hid_report::buttons::button1;
    if (button == "right") btn_flag = vhid_driver::hid_report::buttons::button2;
    else if (button == "middle") btn_flag = vhid_driver::hid_report::buttons::button3;

    for (int i = 0; i < std::max(1, count); ++i) {
      vhid_driver::hid_report::pointing_input down;
      down.buttons.insert(btn_flag);
      client->async_post_report(down);
      std::this_thread::sleep_for(std::chrono::milliseconds(35));

      vhid_driver::hid_report::pointing_input up;
      client->async_post_report(up);
      std::this_thread::sleep_for(std::chrono::milliseconds(45));
    }
  } else if (cmd == "type") {
    constexpr size_t kMaxStdinBytes = 4096;
    std::string text;
    char buffer[256];
    while (std::cin) {
      std::cin.read(buffer, sizeof(buffer));
      std::streamsize got = std::cin.gcount();
      if (got <= 0) {
        break;
      }
      if (text.size() + static_cast<size_t>(got) > kMaxStdinBytes) {
        std::cerr << "Input exceeds " << kMaxStdinBytes << " bytes limit\n";
        return 1;
      }
      text.append(buffer, static_cast<size_t>(got));
    }
    for (char c : text) {
      if (auto ks = ascii_to_hid_usage(c)) {
        send_key_usage(*client, ks->usage, ks->shift);
      }
    }
    if (press_enter) {
      send_key_usage(*client, type_safe::get(pqrs::hid::usage::keyboard_or_keypad::keyboard_return_or_enter), false);
    }
  } else if (cmd == "key") {
    using kb = pqrs::hid::usage::keyboard_or_keypad;
    bool shift = false, cmd_mod = false, ctrl = false, alt = false;
    uint16_t usage = 0;
    std::stringstream ss(shortcut);
    std::string tok;
    while (std::getline(ss, tok, '+')) {
      for (auto& ch : tok) ch = static_cast<char>(std::tolower(static_cast<unsigned char>(ch)));
      if (tok == "shift") shift = true;
      else if (tok == "cmd" || tok == "command" || tok == "meta") cmd_mod = true;
      else if (tok == "ctrl" || tok == "control") ctrl = true;
      else if (tok == "alt" || tok == "option") alt = true;
      else if (tok == "return" || tok == "enter") usage = type_safe::get(kb::keyboard_return_or_enter);
      else if (tok == "escape" || tok == "esc") usage = type_safe::get(kb::keyboard_escape);
      else if (tok == "tab") usage = type_safe::get(kb::keyboard_tab);
      else if (tok == "space") usage = type_safe::get(kb::keyboard_spacebar);
      else if (tok == "backspace") usage = type_safe::get(kb::keyboard_delete_or_backspace);
      else if (tok == "left") usage = type_safe::get(kb::keyboard_left_arrow);
      else if (tok == "right") usage = type_safe::get(kb::keyboard_right_arrow);
      else if (tok == "up") usage = type_safe::get(kb::keyboard_up_arrow);
      else if (tok == "down") usage = type_safe::get(kb::keyboard_down_arrow);
      else if (tok.size() == 1) {
        if (auto ks = ascii_to_hid_usage(tok[0])) usage = ks->usage;
      }
    }
    if (usage != 0) {
      send_key_usage(*client, usage, shift, cmd_mod, ctrl, alt);
    }
  }

  std::this_thread::sleep_for(std::chrono::milliseconds(50));
  client.reset();
  pqrs::dispatcher::extra::terminate_shared_dispatcher();
  return 0;
}
