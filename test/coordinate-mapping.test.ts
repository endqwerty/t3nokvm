import { describe, expect, it } from "vitest";
import { mapToLogicalCoords, mapToRfbCoords } from "../src/macos/backends.js";

describe("coordinate mapping across logical, framebuffer, and downscaled image spaces", () => {
  const geom5k = {
    imageWidth: 1920,
    imageHeight: 1080,
    framebufferWidth: 5120,
    framebufferHeight: 2880,
    logicalWidth: 2560,
    logicalHeight: 1440,
  };
  const logical5k = { width: 2560, height: 1440 };

  it("maps image coordinates read from a 1920x1080 PNG to 5120x2880 RFB pixels", () => {
    expect(mapToRfbCoords(960, 540, "image", 5120, 2880, logical5k, geom5k)).toEqual({
      x: 2560,
      y: 1440,
    });
  });

  it("maps logical coordinates to 2x Retina RFB pixels", () => {
    expect(mapToRfbCoords(100, 200, "logical", 5120, 2880, logical5k, geom5k)).toEqual({
      x: 200,
      y: 400,
    });
  });

  it("passes framebuffer coordinates directly to RFB and scales them to logical backends", () => {
    expect(mapToRfbCoords(1200, 800, "framebuffer", 5120, 2880, logical5k, geom5k)).toEqual({
      x: 1200,
      y: 800,
    });
    expect(mapToLogicalCoords(1200, 800, "framebuffer", logical5k, geom5k)).toEqual({
      x: 600,
      y: 400,
    });
  });

  it("maps image coordinates to logical points for CGEvent/DriverKit backends", () => {
    expect(mapToLogicalCoords(960, 540, "image", logical5k, geom5k)).toEqual({
      x: 1280,
      y: 720,
    });
  });

  it("throws when image coordinate space is used before a screenshot populates geometry", () => {
    expect(() => mapToRfbCoords(10, 10, "image", 5120, 2880, logical5k, null)).toThrow(
      /mac_screenshot/,
    );
  });

  it("maps ScreenCaptureKit geometry without framebufferWidth accurately", () => {
    const sckGeom = {
      imageWidth: 1920,
      imageHeight: 1080,
      logicalWidth: 2560,
      logicalHeight: 1440,
    };
    expect(mapToRfbCoords(960, 540, "image", 5120, 2880, logical5k, sckGeom)).toEqual({
      x: 2560,
      y: 1440,
    });
    expect(mapToLogicalCoords(960, 540, "image", logical5k, sckGeom)).toEqual({
      x: 1280,
      y: 720,
    });
  });
});
