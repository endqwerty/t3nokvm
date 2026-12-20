# `t3nokvm-vhid` (Optional DriverKit Hardware-Class Virtual HID Helper)

`t3nokvm-vhid` connects to the already-notarized, Public Domain [`Karabiner-DriverKit-VirtualHIDDevice`](https://github.com/pqrs-org/Karabiner-DriverKit-VirtualHIDDevice) system extension (`org.pqrs.Karabiner-DriverKit-VirtualHIDDevice`) to emit genuine hardware-recognized HID keyboard and pointing reports on macOS 13–27.

Unlike `CGEventPost`, events dispatched through a DriverKit `IOUserHIDEventService` are treated by macOS WindowServer as physical USB HID hardware.

## One-Time Owner Setup (on the target Mac)

1. Install the latest signed `.pkg` from `pqrs-org/Karabiner-DriverKit-VirtualHIDDevice` releases.
2. Activate the DriverKit extension once (requires physical owner click in System Settings > Login Items & Extensions > Driver Extensions):
   ```bash
   /Applications/.Karabiner-VirtualHIDDevice-Manager.app/Contents/MacOS/Karabiner-VirtualHIDDevice-Manager activate
   systemextensionsctl list | grep Karabiner-DriverKit-VirtualHIDDevice
   ```
3. Run the Karabiner virtual HID daemon (or install a LaunchDaemon for it):
   ```bash
   sudo '/Library/Application Support/org.pqrs/Karabiner-DriverKit-VirtualHIDDevice/Applications/Karabiner-VirtualHIDDevice-Daemon.app/Contents/MacOS/Karabiner-VirtualHIDDevice-Daemon'
   ```
4. Build `t3nokvm-vhid`:
   ```bash
   git clone --depth 1 --recursive https://github.com/pqrs-org/Karabiner-DriverKit-VirtualHIDDevice vendor/Karabiner-DriverKit-VirtualHIDDevice
   cmake -B build -DCMAKE_BUILD_TYPE=Release
   cmake --build build -j
   sudo install -m 0755 build/t3nokvm-vhid /usr/local/bin/t3nokvm-vhid
   ```
