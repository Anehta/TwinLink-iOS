// SPDX-License-Identifier: GPL-3.0-or-later
import AppKit
import CoreGraphics
import ImageIO

let root = URL(fileURLWithPath: "build/Assets.xcassets", isDirectory: true)
let dir = root.appendingPathComponent("AppIcon.appiconset", isDirectory: true)
try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
let size = 1024
let space = CGColorSpaceCreateDeviceRGB()
let ctx = CGContext(data: nil, width: size, height: size, bitsPerComponent: 8,
                    bytesPerRow: size * 4, space: space, bitmapInfo: CGImageAlphaInfo.noneSkipLast.rawValue)!
let colors = [CGColor(red: 0.018, green: 0.074, blue: 0.145, alpha: 1),
              CGColor(red: 0.056, green: 0.23, blue: 0.27, alpha: 1)]
ctx.drawLinearGradient(CGGradient(colorsSpace: space, colors: colors as CFArray, locations: [0,1])!,
                       start: CGPoint(x: 0, y: 1024), end: CGPoint(x: 1024, y: 0), options: [])
ctx.setLineCap(.round)
ctx.setLineJoin(.round)
let sea = CGColor(red: 0.34, green: 0.96, blue: 0.81, alpha: 1)
let sky = CGColor(red: 0.46, green: 0.72, blue: 1, alpha: 1)
func link(_ color: CGColor) {
    ctx.setLineWidth(86)
    ctx.setStrokeColor(color)
    ctx.move(to: CGPoint(x: 585, y: 710))
    ctx.addLine(to: CGPoint(x: 388, y: 710))
    ctx.addCurve(to: CGPoint(x: 388, y: 324),
                 control1: CGPoint(x: 133, y: 710), control2: CGPoint(x: 133, y: 324))
    ctx.addLine(to: CGPoint(x: 413, y: 324))
    ctx.strokePath()
}
ctx.translateBy(x: 512, y: 512)
ctx.rotate(by: .pi / 4)
ctx.translateBy(x: -512, y: -512)
link(sea)
ctx.translateBy(x: 1024, y: 1024)
ctx.rotate(by: .pi)
link(sky)
ctx.setStrokeColor(CGColor(gray: 1, alpha: 1))
ctx.setLineWidth(74)
ctx.move(to: CGPoint(x: 389, y: 516))
ctx.addLine(to: CGPoint(x: 635, y: 516))
ctx.strokePath()
let png = CGImageDestinationCreateWithURL(dir.appendingPathComponent("TwinLink.png") as CFURL,
                                          "public.png" as CFString, 1, nil)!
CGImageDestinationAddImage(png, ctx.makeImage()!, nil)
precondition(CGImageDestinationFinalize(png))
let info = ["author": "xcode" as Any, "version": 1 as Any]
func save(_ object: [String:Any], in folder: URL) throws {
    try JSONSerialization.data(withJSONObject: object, options: .sortedKeys)
        .write(to: folder.appendingPathComponent("Contents.json"))
}
try save(["info":info], in: root)
try save(["info":info, "images":[["idiom":"universal", "platform":"ios", "size":"1024x1024", "filename":"TwinLink.png"]]], in: dir)
