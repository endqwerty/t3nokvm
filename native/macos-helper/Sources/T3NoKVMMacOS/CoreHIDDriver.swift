import Foundation

#if canImport(CoreHID)
import CoreHID
#endif

struct CoreHIDProbeResult: Codable {
    let sdkAvailable: Bool
    let virtualDeviceInitialized: Bool
    let details: String
}

enum CoreHIDProbe {
    static func check() -> CoreHIDProbeResult {
        #if canImport(CoreHID)
        if #available(macOS 15.0, *) {
            // Minimal standard 3-button mouse HID descriptor to probe whether this binary
            // holds Apple's restricted `com.apple.developer.hid.virtual.device` entitlement.
            let descriptor = Data([
                0x05, 0x01, 0x09, 0x02, 0xA1, 0x01, 0x09, 0x01,
                0xA1, 0x00, 0x05, 0x09, 0x19, 0x01, 0x29, 0x03,
                0x15, 0x00, 0x25, 0x01, 0x95, 0x03, 0x75, 0x01,
                0x81, 0x02, 0x95, 0x01, 0x75, 0x05, 0x81, 0x01,
                0x05, 0x01, 0x09, 0x30, 0x09, 0x31, 0x15, 0x81,
                0x25, 0x7F, 0x75, 0x08, 0x95, 0x02, 0x81, 0x06,
                0xC0, 0xC0,
            ])
            let props = HIDVirtualDevice.Properties(
                descriptor: descriptor,
                vendorID: 0x1337,
                productID: 0x0001
            )
            if HIDVirtualDevice(properties: props) != nil {
                return CoreHIDProbeResult(
                    sdkAvailable: true,
                    virtualDeviceInitialized: true,
                    details: "CoreHID HIDVirtualDevice initialized successfully (binary has com.apple.developer.hid.virtual.device entitlement)."
                )
            }
            return CoreHIDProbeResult(
                sdkAvailable: true,
                virtualDeviceInitialized: false,
                details: "CoreHID SDK is present, but HIDVirtualDevice(properties:) returned nil because this binary lacks Apple's restricted com.apple.developer.hid.virtual.device entitlement. Use RFB or Karabiner-DriverKit-VirtualHIDDevice instead."
            )
        }
        #endif

        return CoreHIDProbeResult(
            sdkAvailable: false,
            virtualDeviceInitialized: false,
            details: "CoreHID framework requires macOS 15.0+ SDK."
        )
    }
}
