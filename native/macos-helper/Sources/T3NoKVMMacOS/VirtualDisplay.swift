import CoreGraphics
import Foundation

/// Creates a persistent software-backed headless virtual monitor using Apple's
/// CoreGraphics `CGVirtualDisplay` runtime classes (same mechanism as DeskPad/BetterDisplay).
/// Keeps the virtual monitor alive until SIGTERM/SIGINT so headless Macs stay attached
/// without an HDMI dummy plug and do not collapse displays on Screen Sharing disconnect.
enum VirtualDisplayHost {
    private static let minDimension = 1
    private static let maxDimension = 16384

    static func createRetainedDisplay(width: Int, height: Int, hiDpi: Bool) throws -> NSObject {
        guard (minDimension...maxDimension).contains(width),
              (minDimension...maxDimension).contains(height)
        else {
            throw NSError(
                domain: "t3nokvm.virtualdisplay",
                code: 4,
                userInfo: [NSLocalizedDescriptionKey: "Virtual display width and height must be between \(minDimension) and \(maxDimension)."]
            )
        }

        let scale = hiDpi ? 2 : 1
        let (pixelWidth, widthOverflow) = width.multipliedReportingOverflow(by: scale)
        let (pixelHeight, heightOverflow) = height.multipliedReportingOverflow(by: scale)
        guard !widthOverflow, !heightOverflow,
              pixelWidth > 0, pixelHeight > 0,
              pixelWidth <= Int(UInt32.max), pixelHeight <= Int(UInt32.max)
        else {
            throw NSError(
                domain: "t3nokvm.virtualdisplay",
                code: 5,
                userInfo: [NSLocalizedDescriptionKey: "Virtual display pixel dimensions overflow supported range."]
            )
        }

        guard
            let descriptorClass = NSClassFromString("CGVirtualDisplayDescriptor") as? NSObject.Type,
            let settingsClass = NSClassFromString("CGVirtualDisplaySettings") as? NSObject.Type,
            let modeClass = NSClassFromString("CGVirtualDisplayMode") as? NSObject.Type,
            let displayClass = NSClassFromString("CGVirtualDisplay") as? NSObject.Type
        else {
            throw NSError(
                domain: "t3nokvm.virtualdisplay",
                code: 1,
                userInfo: [NSLocalizedDescriptionKey: "CGVirtualDisplay runtime classes are unavailable on this macOS version."]
            )
        }

        let descriptor = descriptorClass.init()
        descriptor.setValue("T3NoKVM Virtual Display", forKey: "name")
        descriptor.setValue(UInt32(pixelWidth), forKey: "maxPixelsWide")
        descriptor.setValue(UInt32(pixelHeight), forKey: "maxPixelsHigh")
        descriptor.setValue(NSValue(size: NSSize(width: 527, height: 296)), forKey: "sizeInMillimeters")
        descriptor.setValue(UInt32(0x1337), forKey: "productID")
        descriptor.setValue(UInt32(0x4E4B), forKey: "vendorID")
        descriptor.setValue(UInt32(0x0001), forKey: "serialNum")
        descriptor.setValue(DispatchQueue.main, forKey: "queue")

        let initSel = NSSelectorFromString("initWithDescriptor:")
        guard displayClass.instancesRespond(to: initSel) else {
            throw NSError(
                domain: "t3nokvm.virtualdisplay",
                code: 2,
                userInfo: [NSLocalizedDescriptionKey: "CGVirtualDisplay.initWithDescriptor: selector missing."]
            )
        }

        let displayAlloc = displayClass.perform(NSSelectorFromString("alloc"))?.takeUnretainedValue() as? NSObject
        guard let display = displayAlloc?.perform(initSel, with: descriptor)?.takeUnretainedValue() as? NSObject else {
            throw NSError(
                domain: "t3nokvm.virtualdisplay",
                code: 3,
                userInfo: [NSLocalizedDescriptionKey: "Failed to initialize CGVirtualDisplay. Ensure an active Aqua GUI session is logged in."]
            )
        }

        let modeObj: NSObject = {
            let m = modeClass.init()
            m.setValue(UInt32(width), forKey: "width")
            m.setValue(UInt32(height), forKey: "height")
            m.setValue(60.0, forKey: "refreshRate")
            return m
        }()

        let settings = settingsClass.init()
        settings.setValue(hiDpi ? UInt32(1) : UInt32(0), forKey: "hiDPI")
        settings.setValue([modeObj], forKey: "modes")

        let applySel = NSSelectorFromString("applySettings:")
        if display.responds(to: applySel) {
            _ = display.perform(applySel, with: settings)
        }

        return display
    }

    static func run(width: Int, height: Int, hiDpi: Bool) throws -> Never {
        let display = try createRetainedDisplay(width: width, height: height, hiDpi: hiDpi)
        let displayID = display.value(forKey: "displayID") as? UInt32 ?? 0
        print("{\"status\":\"running\",\"displayID\":\(displayID),\"width\":\(width),\"height\":\(height),\"hiDpi\":\(hiDpi)}")
        fflush(stdout)

        withExtendedLifetime(display) {
            RunLoop.main.run()
        }
        exit(0)
    }
}
